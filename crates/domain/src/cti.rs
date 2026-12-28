//! Cyber Threat Intelligence (CTI) bounded parsers and asset/finding correlation.
//!
//! Provides pure-Rust, strictly bounded ingestion for:
//! - CISA Known Exploited Vulnerabilities (KEV) JSON catalogs
//! - FIRST Exploit Prediction Scoring System (EPSS) JSON feeds
//! - STIX 2.1 JSON bundles (`indicator`, `malware`, `threat-actor`, `vulnerability`)
//!
//! Includes deterministic correlation of ingested CTI against the workspace
//! [`AssetGraph`] and [`FindingRecord`] list to produce auditable priority boosts.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::graph::AssetGraph;
use crate::store::FindingRecord;

/// Maximum raw JSON payload accepted by CTI parsers (4 MiB).
pub const MAX_CTI_JSON_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of catalog/feed/bundle entries accepted per CTI ingest call.
pub const MAX_CTI_ENTRIES: usize = 10_000;
/// Maximum character length retained for any single untrusted CTI text field.
pub const MAX_CTI_FIELD_CHARS: usize = 4_096;
/// Maximum number of IOCs extracted from a single STIX indicator pattern.
pub const MAX_IOCS_PER_PATTERN: usize = 64;

/// Typed errors returned by CTI parsers and validators.
#[derive(Debug, Error, Clone, PartialEq)]
pub enum CtiError {
    #[error("CTI payload is empty")]
    EmptyInput,
    #[error("CTI payload too large: {bytes} bytes exceeds limit of {max_bytes} bytes")]
    InputTooLarge { bytes: usize, max_bytes: usize },
    #[error("CTI payload contains {count} entries, exceeding limit of {max_entries}")]
    TooManyEntries { count: usize, max_entries: usize },
    #[error("invalid CTI JSON: {0}")]
    InvalidJson(String),
    #[error("missing required {context} field '{field}'")]
    MissingField {
        context: &'static str,
        field: &'static str,
    },
    #[error("invalid CVE identifier '{0}'")]
    InvalidCveId(String),
    #[error("invalid EPSS probability {value} for {cve_id}: must be finite in 0.0..=1.0")]
    InvalidEpssScore { cve_id: String, value: f64 },
    #[error("invalid EPSS percentile {value} for {cve_id}: must be finite in 0.0..=1.0")]
    InvalidEpssPercentile { cve_id: String, value: f64 },
    #[error("invalid STIX 2.1 bundle: {0}")]
    InvalidStixBundle(String),
}

/// CISA KEV ransomware campaign association status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RansomwareCampaignUse {
    Known,
    Unknown,
}

impl RansomwareCampaignUse {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Known => "Known",
            Self::Unknown => "Unknown",
        }
    }

    #[must_use]
    pub const fn is_known(self) -> bool {
        matches!(self, Self::Known)
    }
}

impl fmt::Display for RansomwareCampaignUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized CISA Known Exploited Vulnerabilities (KEV) catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KevEntry {
    pub cve_id: String,
    pub vendor_project: String,
    pub product: String,
    pub vulnerability_name: String,
    pub date_added: String,
    pub due_date: String,
    pub known_ransomware_campaign_use: RansomwareCampaignUse,
    pub short_description: Option<String>,
    pub required_action: Option<String>,
}

/// Validated FIRST EPSS feed entry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EpssEntry {
    pub cve_id: String,
    /// Probability of exploitation in the next 30 days, strictly in `[0.0, 1.0]`.
    pub epss: f64,
    /// Relative percentile rank across scored CVEs, strictly in `[0.0, 1.0]` when present.
    pub percentile: Option<f64>,
    pub date: Option<String>,
}

/// Category of an Indicator of Compromise (IOC) extracted from STIX 2.1 patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StixIocKind {
    Ipv4,
    Ipv6,
    Domain,
    Url,
    Sha256,
    Sha1,
    Md5,
    Email,
}

impl StixIocKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
            Self::Domain => "domain",
            Self::Url => "url",
            Self::Sha256 => "sha256",
            Self::Sha1 => "sha1",
            Self::Md5 => "md5",
            Self::Email => "email",
        }
    }
}

impl fmt::Display for StixIocKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Normalized IOC extracted from a STIX 2.1 `indicator` pattern.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StixIoc {
    pub kind: StixIocKind,
    pub value: String,
    pub indicator_id: String,
}

/// Parsed STIX 2.1 `indicator` domain object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StixIndicator {
    pub id: String,
    pub name: String,
    pub pattern: String,
    pub pattern_type: String,
    pub valid_from: Option<String>,
    pub labels: Vec<String>,
    pub extracted_iocs: Vec<StixIoc>,
}

/// Parsed STIX 2.1 `malware` domain object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StixMalware {
    pub id: String,
    pub name: String,
    pub is_family: bool,
    pub malware_types: Vec<String>,
    pub description: Option<String>,
}

/// Parsed STIX 2.1 `threat-actor` domain object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StixThreatActor {
    pub id: String,
    pub name: String,
    pub threat_actor_types: Vec<String>,
    pub aliases: Vec<String>,
    pub sophistication: Option<String>,
    pub primary_motivation: Option<String>,
}

/// Parsed STIX 2.1 `vulnerability` domain object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StixVulnerability {
    pub id: String,
    pub name: String,
    pub cve_ids: Vec<String>,
    pub description: Option<String>,
}

/// Structured summary produced by [`parse_stix_bundle`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StixBundleSummary {
    pub bundle_id: String,
    pub total_objects: usize,
    pub indicators: Vec<StixIndicator>,
    pub iocs: Vec<StixIoc>,
    pub malware: Vec<StixMalware>,
    pub threat_actors: Vec<StixThreatActor>,
    pub vulnerabilities: Vec<StixVulnerability>,
}

/// Reason a finding or asset received a CTI priority boost.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CtiMatchReason {
    KevListed {
        cve_id: String,
        ransomware_campaign: bool,
    },
    StixVulnerability {
        cve_id: String,
        stix_id: String,
    },
    StixIoc {
        ioc_kind: StixIocKind,
        value: String,
        indicator_id: String,
    },
}

/// CTI correlation result for a single workspace finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtiFindingCorrelation {
    pub finding_id: String,
    pub title: String,
    pub base_severity: String,
    pub asset_id: Option<String>,
    pub matched_cves: Vec<String>,
    pub matched_iocs: Vec<StixIoc>,
    pub in_kev: bool,
    pub ransomware_linked: bool,
    /// Deterministic additive priority boost (`0..=100`).
    pub priority_boost: u8,
    /// Resulting combined priority score (`0..=100`).
    pub recommended_priority_score: u8,
    pub reasons: Vec<CtiMatchReason>,
}

/// CTI correlation result for a single asset node in the [`AssetGraph`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtiAssetCorrelation {
    pub asset_id: String,
    pub asset_label: String,
    pub matched_cves: Vec<String>,
    pub matched_iocs: Vec<StixIoc>,
    pub in_kev: bool,
    pub ransomware_linked: bool,
    /// Deterministic additive priority boost (`0..=100`).
    pub priority_boost: u8,
    pub reasons: Vec<CtiMatchReason>,
}

/// Full correlation output produced by [`correlate_cti_with_assets`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtiCorrelationReport {
    pub matched_findings: Vec<CtiFindingCorrelation>,
    pub matched_assets: Vec<CtiAssetCorrelation>,
    pub matched_cve_ids: Vec<String>,
    pub matched_iocs: Vec<StixIoc>,
    pub kev_hit_count: usize,
    pub ransomware_kev_hit_count: usize,
    pub stix_ioc_hit_count: usize,
    pub stix_vuln_hit_count: usize,
}

/// Validate that an EPSS score is finite and inside `[0.0, 1.0]`.
pub fn validate_epss_probability(cve_id: &str, value: f64) -> Result<f64, CtiError> {
    if !value.is_finite() || !(0.0..=1.0).contains(&value) {
        return Err(CtiError::InvalidEpssScore {
            cve_id: cve_id.to_string(),
            value,
        });
    }
    Ok(value)
}

/// Parse a bounded CISA Known Exploited Vulnerabilities (KEV) JSON catalog.
///
/// Accepts either the standard CISA wrapper object (`{ "vulnerabilities": [...] }`)
/// or a top-level JSON array of KEV objects. Entries are deduplicated by `cve_id`
/// (first occurrence wins) and returned in deterministic `cve_id` order.
pub fn parse_kev_catalog(json: &str) -> Result<Vec<KevEntry>, CtiError> {
    let root = parse_bounded_json(json)?;
    let raw_items = if let Some(arr) = root.get("vulnerabilities").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = root.as_array() {
        arr
    } else {
        return Err(CtiError::MissingField {
            context: "KEV catalog",
            field: "vulnerabilities",
        });
    };

    if raw_items.len() > MAX_CTI_ENTRIES {
        return Err(CtiError::TooManyEntries {
            count: raw_items.len(),
            max_entries: MAX_CTI_ENTRIES,
        });
    }

    let mut by_cve: BTreeMap<String, KevEntry> = BTreeMap::new();
    for item in raw_items {
        let obj = item
            .as_object()
            .ok_or_else(|| CtiError::InvalidJson("KEV entry must be a JSON object".to_string()))?;

        let raw_cve = required_str(obj, "KEV entry", &["cveID", "cve_id"])?;
        let cve_id = normalize_cve_id(raw_cve)?;
        let vendor_project = clean_field(required_str(
            obj,
            "KEV entry",
            &["vendorProject", "vendor_project"],
        )?);
        let product = clean_field(required_str(obj, "KEV entry", &["product"])?);
        let vulnerability_name = clean_field(required_str(
            obj,
            "KEV entry",
            &["vulnerabilityName", "vulnerability_name"],
        )?);
        let date_added = clean_field(required_str(
            obj,
            "KEV entry",
            &["dateAdded", "date_added"],
        )?);
        let due_date = clean_field(required_str(obj, "KEV entry", &["dueDate", "due_date"])?);

        let known_ransomware_campaign_use = parse_ransomware_use(
            obj.get("knownRansomwareCampaignUse")
                .or_else(|| obj.get("known_ransomware_campaign_use")),
        );
        let short_description =
            optional_str(obj, &["shortDescription", "short_description"]).map(clean_field);
        let required_action =
            optional_str(obj, &["requiredAction", "required_action"]).map(clean_field);

        by_cve.entry(cve_id.clone()).or_insert(KevEntry {
            cve_id,
            vendor_project,
            product,
            vulnerability_name,
            date_added,
            due_date,
            known_ransomware_campaign_use,
            short_description,
            required_action,
        });
    }

    Ok(by_cve.into_values().collect())
}

/// Parse a bounded FIRST EPSS JSON feed, rejecting `NaN`, `±Inf`, and values outside `[0.0, 1.0]`.
///
/// Accepts `{ "data": [...] }`, `{ "entries": [...] }`, or a top-level JSON array.
/// Numeric values encoded as either JSON numbers or numeric strings are supported.
pub fn parse_epss_feed(json: &str) -> Result<Vec<EpssEntry>, CtiError> {
    let root = parse_bounded_json(json)?;
    let raw_items = if let Some(arr) = root.get("data").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = root.get("entries").and_then(Value::as_array) {
        arr
    } else if let Some(arr) = root.as_array() {
        arr
    } else {
        return Err(CtiError::MissingField {
            context: "EPSS feed",
            field: "data",
        });
    };

    if raw_items.len() > MAX_CTI_ENTRIES {
        return Err(CtiError::TooManyEntries {
            count: raw_items.len(),
            max_entries: MAX_CTI_ENTRIES,
        });
    }

    let mut by_cve: BTreeMap<String, EpssEntry> = BTreeMap::new();
    for item in raw_items {
        let obj = item
            .as_object()
            .ok_or_else(|| CtiError::InvalidJson("EPSS entry must be a JSON object".to_string()))?;

        let raw_cve = required_str(obj, "EPSS entry", &["cve", "cve_id", "cveID"])?;
        let cve_id = normalize_cve_id(raw_cve)?;

        let epss_val =
            obj.get("epss")
                .or_else(|| obj.get("epss_score"))
                .ok_or(CtiError::MissingField {
                    context: "EPSS entry",
                    field: "epss",
                })?;
        let epss = parse_unit_interval_number(&cve_id, epss_val, false)?;

        let percentile = match obj.get("percentile") {
            Some(val) if !val.is_null() => Some(parse_unit_interval_number(&cve_id, val, true)?),
            _ => None,
        };

        let date = optional_str(obj, &["date"]).map(clean_field);

        by_cve.entry(cve_id.clone()).or_insert(EpssEntry {
            cve_id,
            epss,
            percentile,
            date,
        });
    }

    Ok(by_cve.into_values().collect())
}

/// Parse a bounded STIX 2.1 JSON bundle, extracting `indicator`, `malware`,
/// `threat-actor`, and `vulnerability` objects along with normalized IOCs.
pub fn parse_stix_bundle(json: &str) -> Result<StixBundleSummary, CtiError> {
    let root = parse_bounded_json(json)?;
    let obj = root.as_object().ok_or_else(|| {
        CtiError::InvalidStixBundle("bundle root must be a JSON object".to_string())
    })?;

    let root_type = obj.get("type").and_then(Value::as_str).unwrap_or("");
    if root_type != "bundle" {
        return Err(CtiError::InvalidStixBundle(format!(
            "expected root type 'bundle', got '{root_type}'"
        )));
    }

    let bundle_id = optional_str(obj, &["id"])
        .map(clean_field)
        .filter(|s| !s.is_empty())
        .ok_or(CtiError::MissingField {
            context: "STIX bundle",
            field: "id",
        })?;

    let objects = obj
        .get("objects")
        .and_then(Value::as_array)
        .ok_or(CtiError::MissingField {
            context: "STIX bundle",
            field: "objects",
        })?;

    if objects.len() > MAX_CTI_ENTRIES {
        return Err(CtiError::TooManyEntries {
            count: objects.len(),
            max_entries: MAX_CTI_ENTRIES,
        });
    }

    let mut summary = StixBundleSummary {
        bundle_id,
        total_objects: objects.len(),
        ..StixBundleSummary::default()
    };
    let mut ioc_set: BTreeSet<StixIoc> = BTreeSet::new();

    for raw_obj in objects {
        let Some(entry) = raw_obj.as_object() else {
            return Err(CtiError::InvalidStixBundle(
                "STIX bundle object entries must be JSON objects".to_string(),
            ));
        };
        let obj_type = entry.get("type").and_then(Value::as_str).unwrap_or("");
        let id = optional_str(entry, &["id"])
            .map(clean_field)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{obj_type}--unknown"));

        match obj_type {
            "indicator" => {
                let pattern = optional_str(entry, &["pattern"])
                    .map(clean_field)
                    .unwrap_or_default();
                let pattern_type = optional_str(entry, &["pattern_type"])
                    .map(clean_field)
                    .unwrap_or_else(|| "stix".to_string());
                let name = optional_str(entry, &["name"])
                    .map(clean_field)
                    .unwrap_or_else(|| id.clone());
                let valid_from = optional_str(entry, &["valid_from"]).map(clean_field);
                let labels = collect_string_array(entry.get("labels"));

                let extracted_iocs = if pattern_type.eq_ignore_ascii_case("stix") {
                    extract_stix_pattern_iocs(&id, &pattern)
                } else {
                    Vec::new()
                };
                for ioc in &extracted_iocs {
                    ioc_set.insert(ioc.clone());
                }

                summary.indicators.push(StixIndicator {
                    id,
                    name,
                    pattern,
                    pattern_type,
                    valid_from,
                    labels,
                    extracted_iocs,
                });
            }
            "malware" => {
                let name = optional_str(entry, &["name"])
                    .map(clean_field)
                    .unwrap_or_else(|| id.clone());
                let is_family = entry
                    .get("is_family")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let malware_types = collect_string_array(entry.get("malware_types"));
                let description = optional_str(entry, &["description"]).map(clean_field);

                summary.malware.push(StixMalware {
                    id,
                    name,
                    is_family,
                    malware_types,
                    description,
                });
            }
            "threat-actor" => {
                let name = optional_str(entry, &["name"])
                    .map(clean_field)
                    .unwrap_or_else(|| id.clone());
                let threat_actor_types = collect_string_array(entry.get("threat_actor_types"));
                let aliases = collect_string_array(entry.get("aliases"));
                let sophistication = optional_str(entry, &["sophistication"]).map(clean_field);
                let primary_motivation =
                    optional_str(entry, &["primary_motivation"]).map(clean_field);

                summary.threat_actors.push(StixThreatActor {
                    id,
                    name,
                    threat_actor_types,
                    aliases,
                    sophistication,
                    primary_motivation,
                });
            }
            "vulnerability" => {
                let name = optional_str(entry, &["name"])
                    .map(clean_field)
                    .unwrap_or_else(|| id.clone());
                let description = optional_str(entry, &["description"]).map(clean_field);

                let mut cve_set = BTreeSet::new();
                extract_cve_ids_into(&name, &mut cve_set);
                if let Some(desc) = &description {
                    extract_cve_ids_into(desc, &mut cve_set);
                }
                if let Some(ext_refs) = entry.get("external_references").and_then(Value::as_array) {
                    for ext in ext_refs {
                        if let Some(ext_id) = ext.get("external_id").and_then(Value::as_str) {
                            extract_cve_ids_into(ext_id, &mut cve_set);
                        }
                    }
                }

                summary.vulnerabilities.push(StixVulnerability {
                    id,
                    name,
                    cve_ids: cve_set.into_iter().collect(),
                    description,
                });
            }
            _ => {}
        }
    }

    summary.indicators.sort_by(|a, b| a.id.cmp(&b.id));
    summary.malware.sort_by(|a, b| a.id.cmp(&b.id));
    summary.threat_actors.sort_by(|a, b| a.id.cmp(&b.id));
    summary.vulnerabilities.sort_by(|a, b| a.id.cmp(&b.id));
    summary.iocs = ioc_set.into_iter().collect();

    Ok(summary)
}

/// Correlate ingested CISA KEV entries and STIX 2.1 bundle objects against the workspace
/// [`AssetGraph`] and [`FindingRecord`] list, assigning deterministic priority boosts.
#[must_use]
pub fn correlate_cti_with_assets(
    graph: &AssetGraph,
    findings: &[FindingRecord],
    kev: &[KevEntry],
    stix: &StixBundleSummary,
) -> CtiCorrelationReport {
    let mut kev_by_cve: BTreeMap<String, &KevEntry> = BTreeMap::new();
    for entry in kev {
        kev_by_cve
            .entry(entry.cve_id.to_ascii_uppercase())
            .or_insert(entry);
    }

    let mut stix_vulns_by_cve: BTreeMap<String, Vec<&str>> = BTreeMap::new();
    for vuln in &stix.vulnerabilities {
        for cve in &vuln.cve_ids {
            stix_vulns_by_cve
                .entry(cve.to_ascii_uppercase())
                .or_default()
                .push(vuln.id.as_str());
        }
    }

    let ioc_index = StixIocIndex::build(&stix.iocs);

    let snapshot = graph.export_snapshot();
    let mut asset_search_text: BTreeMap<String, String> = BTreeMap::new();
    let mut matched_assets = Vec::new();
    let mut all_matched_cves: BTreeSet<String> = BTreeSet::new();
    let mut all_matched_iocs: BTreeSet<StixIoc> = BTreeSet::new();
    let mut kev_hit_count = 0usize;
    let mut ransomware_kev_hit_count = 0usize;
    let mut stix_ioc_hit_count = 0usize;
    let mut stix_vuln_hit_count = 0usize;

    for node in &snapshot.nodes {
        let corpus = format!("{} {} {}", node.id, node.label, node.metadata);
        asset_search_text.insert(node.id.clone(), corpus.clone());

        let m = evaluate_text_matches(
            &corpus,
            &kev_by_cve,
            &stix_vulns_by_cve,
            &stix.iocs,
            &ioc_index,
        );
        if m.has_match() {
            for cve in &m.matched_cves {
                all_matched_cves.insert(cve.clone());
            }
            for ioc in &m.matched_iocs {
                all_matched_iocs.insert(ioc.clone());
            }
            if m.in_kev {
                kev_hit_count += 1;
            }
            if m.ransomware_linked {
                ransomware_kev_hit_count += 1;
            }
            stix_ioc_hit_count += m.matched_iocs.len();
            stix_vuln_hit_count += m.stix_vuln_matches;

            matched_assets.push(CtiAssetCorrelation {
                asset_id: node.id.clone(),
                asset_label: node.label.clone(),
                matched_cves: m.matched_cves,
                matched_iocs: m.matched_iocs,
                in_kev: m.in_kev,
                ransomware_linked: m.ransomware_linked,
                priority_boost: m.priority_boost,
                reasons: m.reasons,
            });
        }
    }

    let mut matched_findings = Vec::new();
    for finding in findings {
        let mut corpus = format!(
            "{} {} {} {}",
            finding.title,
            finding.vuln_class,
            finding.summary,
            finding.poc_script.as_deref().unwrap_or("")
        );
        if let Some(asset_id) = &finding.asset_id {
            corpus.push(' ');
            corpus.push_str(asset_id);
            if let Some(asset_text) = asset_search_text.get(asset_id) {
                corpus.push(' ');
                corpus.push_str(asset_text);
            }
        }

        let m = evaluate_text_matches(
            &corpus,
            &kev_by_cve,
            &stix_vulns_by_cve,
            &stix.iocs,
            &ioc_index,
        );
        if m.has_match() {
            for cve in &m.matched_cves {
                all_matched_cves.insert(cve.clone());
            }
            for ioc in &m.matched_iocs {
                all_matched_iocs.insert(ioc.clone());
            }
            if m.in_kev {
                kev_hit_count += 1;
            }
            if m.ransomware_linked {
                ransomware_kev_hit_count += 1;
            }
            stix_ioc_hit_count += m.matched_iocs.len();
            stix_vuln_hit_count += m.stix_vuln_matches;

            let base_score = finding_base_severity_score(&finding.severity);
            let recommended_priority_score = base_score.saturating_add(m.priority_boost).min(100);

            matched_findings.push(CtiFindingCorrelation {
                finding_id: finding.id.clone(),
                title: finding.title.clone(),
                base_severity: finding.severity.clone(),
                asset_id: finding.asset_id.clone(),
                matched_cves: m.matched_cves,
                matched_iocs: m.matched_iocs,
                in_kev: m.in_kev,
                ransomware_linked: m.ransomware_linked,
                priority_boost: m.priority_boost,
                recommended_priority_score,
                reasons: m.reasons,
            });
        }
    }

    matched_assets.sort_by(|a, b| {
        b.priority_boost
            .cmp(&a.priority_boost)
            .then_with(|| b.in_kev.cmp(&a.in_kev))
            .then_with(|| a.asset_id.cmp(&b.asset_id))
    });

    matched_findings.sort_by(|a, b| {
        b.recommended_priority_score
            .cmp(&a.recommended_priority_score)
            .then_with(|| b.priority_boost.cmp(&a.priority_boost))
            .then_with(|| b.in_kev.cmp(&a.in_kev))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    CtiCorrelationReport {
        matched_findings,
        matched_assets,
        matched_cve_ids: all_matched_cves.into_iter().collect(),
        matched_iocs: all_matched_iocs.into_iter().collect(),
        kev_hit_count,
        ransomware_kev_hit_count,
        stix_ioc_hit_count,
        stix_vuln_hit_count,
    }
}

struct MatchAccumulator {
    matched_cves: Vec<String>,
    matched_iocs: Vec<StixIoc>,
    in_kev: bool,
    ransomware_linked: bool,
    stix_vuln_matches: usize,
    priority_boost: u8,
    reasons: Vec<CtiMatchReason>,
}

impl MatchAccumulator {
    fn has_match(&self) -> bool {
        !self.reasons.is_empty()
    }
}

#[derive(Debug)]
struct StixIocIndex {
    ipv4: BTreeMap<String, Vec<usize>>,
    ipv6: BTreeMap<String, Vec<usize>>,
    domains: BTreeMap<String, Vec<usize>>,
    min_domain_len: usize,
    max_domain_len: usize,
    urls: BTreeMap<String, Vec<usize>>,
    min_url_len: usize,
    max_url_len: usize,
    emails: BTreeMap<String, Vec<usize>>,
    hashes: BTreeMap<String, Vec<usize>>,
    min_hash_len: usize,
    max_hash_len: usize,
    fallback: Vec<usize>,
}

impl StixIocIndex {
    fn build(iocs: &[StixIoc]) -> Self {
        let mut index = Self {
            ipv4: BTreeMap::new(),
            ipv6: BTreeMap::new(),
            domains: BTreeMap::new(),
            min_domain_len: usize::MAX,
            max_domain_len: 0,
            urls: BTreeMap::new(),
            min_url_len: usize::MAX,
            max_url_len: 0,
            emails: BTreeMap::new(),
            hashes: BTreeMap::new(),
            min_hash_len: usize::MAX,
            max_hash_len: 0,
            fallback: Vec::new(),
        };

        for (idx, ioc) in iocs.iter().enumerate() {
            let lower = ioc.value.to_ascii_lowercase();
            if lower.is_empty() {
                continue;
            }
            match ioc.kind {
                StixIocKind::Ipv4 => {
                    if lower.contains('.') && lower.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                    {
                        index.ipv4.entry(lower).or_default().push(idx);
                    } else {
                        index.fallback.push(idx);
                    }
                }
                StixIocKind::Ipv6 => {
                    if lower.contains(':')
                        && lower.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
                    {
                        index.ipv6.entry(lower).or_default().push(idx);
                    } else {
                        index.fallback.push(idx);
                    }
                }
                StixIocKind::Domain => {
                    if !lower.starts_with('.')
                        && !lower.ends_with('.')
                        && lower
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                    {
                        index.min_domain_len = index.min_domain_len.min(lower.len());
                        index.max_domain_len = index.max_domain_len.max(lower.len());
                        index.domains.entry(lower).or_default().push(idx);
                    } else {
                        index.fallback.push(idx);
                    }
                }
                StixIocKind::Url => {
                    if (lower.starts_with("http://") || lower.starts_with("https://"))
                        && !lower.chars().any(char::is_whitespace)
                    {
                        index.min_url_len = index.min_url_len.min(lower.len());
                        index.max_url_len = index.max_url_len.max(lower.len());
                        index.urls.entry(lower).or_default().push(idx);
                    } else {
                        index.fallback.push(idx);
                    }
                }
                StixIocKind::Email => {
                    if let Some((local, host)) = lower.split_once('@')
                        && !local.is_empty()
                        && !host.is_empty()
                        && local.bytes().all(is_email_local_byte)
                        && host.bytes().all(is_email_host_byte)
                    {
                        index.emails.entry(lower).or_default().push(idx);
                    } else {
                        index.fallback.push(idx);
                    }
                }
                StixIocKind::Sha256 | StixIocKind::Sha1 | StixIocKind::Md5 => {
                    if lower.bytes().all(|b| b.is_ascii_hexdigit()) {
                        index.min_hash_len = index.min_hash_len.min(lower.len());
                        index.max_hash_len = index.max_hash_len.max(lower.len());
                        index.hashes.entry(lower).or_default().push(idx);
                    } else {
                        index.fallback.push(idx);
                    }
                }
            }
        }

        index
    }

    fn is_empty(&self) -> bool {
        self.ipv4.is_empty()
            && self.ipv6.is_empty()
            && self.domains.is_empty()
            && self.urls.is_empty()
            && self.emails.is_empty()
            && self.hashes.is_empty()
            && self.fallback.is_empty()
    }

    /// Extract candidate tokens from `corpus_lower` in one linear pass and query the
    /// pre-indexed IOC maps in `O(log K)` per candidate token.
    fn collect_matching_indices(&self, corpus_lower: &str, iocs: &[StixIoc]) -> BTreeSet<usize> {
        let mut matched = BTreeSet::new();
        if self.is_empty() {
            return matched;
        }

        let bytes = corpus_lower.as_bytes();
        let check_ipv4 = !self.ipv4.is_empty();
        let check_ipv6 = !self.ipv6.is_empty();
        let check_domains = !self.domains.is_empty();
        let check_hashes = !self.hashes.is_empty();
        let check_emails = !self.emails.is_empty();
        let check_urls = !self.urls.is_empty();

        let mut ipv4_start: Option<usize> = None;
        let mut ipv4_has_dot = false;
        let mut ipv6_start: Option<usize> = None;
        let mut ipv6_has_colon = false;
        let mut domain_start: Option<usize> = None;
        let mut hash_start: Option<usize> = None;

        for i in 0..=bytes.len() {
            let byte = bytes.get(i).copied();

            // 1. IPv4 maximal runs of `[0-9.]`
            if check_ipv4 {
                if let Some(b) = byte
                    && (b.is_ascii_digit() || b == b'.')
                {
                    if ipv4_start.is_none() {
                        ipv4_start = Some(i);
                        ipv4_has_dot = false;
                    }
                    if b == b'.' {
                        ipv4_has_dot = true;
                    }
                } else if let Some(start) = ipv4_start.take() {
                    if ipv4_has_dot
                        && let Some(token) = corpus_lower.get(start..i)
                        && let Some(ids) = self.ipv4.get(token)
                    {
                        matched.extend(ids.iter().copied());
                    }
                    ipv4_has_dot = false;
                }
            }

            // 2. IPv6 maximal runs of `[0-9a-f:]`
            if check_ipv6 {
                if let Some(b) = byte
                    && (b.is_ascii_hexdigit() || b == b':')
                {
                    if ipv6_start.is_none() {
                        ipv6_start = Some(i);
                        ipv6_has_colon = false;
                    }
                    if b == b':' {
                        ipv6_has_colon = true;
                    }
                } else if let Some(start) = ipv6_start.take() {
                    if ipv6_has_colon
                        && let Some(token) = corpus_lower.get(start..i)
                        && let Some(ids) = self.ipv6.get(token)
                    {
                        matched.extend(ids.iter().copied());
                    }
                    ipv6_has_colon = false;
                }
            }

            // 3. Domain maximal runs of `[a-z0-9.-]` and their parent dot-suffixes
            if check_domains {
                if let Some(b) = byte
                    && (b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
                {
                    if domain_start.is_none() {
                        domain_start = Some(i);
                    }
                } else if let Some(start) = domain_start.take()
                    && let Some(mut suffix) = corpus_lower.get(start..i)
                {
                    loop {
                        if suffix.len() < self.min_domain_len {
                            break;
                        }
                        if suffix.len() <= self.max_domain_len
                            && let Some(ids) = self.domains.get(suffix)
                        {
                            matched.extend(ids.iter().copied());
                        }
                        match suffix.find('.') {
                            Some(dot) => suffix = &suffix[dot + 1..],
                            None => break,
                        }
                    }
                }
            }

            // 4. Hex hash maximal runs of `[0-9a-f]`
            if check_hashes {
                if let Some(b) = byte
                    && b.is_ascii_hexdigit()
                {
                    if hash_start.is_none() {
                        hash_start = Some(i);
                    }
                } else if let Some(start) = hash_start.take() {
                    let len = i - start;
                    if len >= self.min_hash_len
                        && len <= self.max_hash_len
                        && let Some(token) = corpus_lower.get(start..i)
                        && let Some(ids) = self.hashes.get(token)
                    {
                        matched.extend(ids.iter().copied());
                    }
                }
            }

            // 5. Email anchored at `@`
            if check_emails && byte == Some(b'@') {
                let mut left = i;
                while left > 0 && is_email_local_byte(bytes[left - 1]) {
                    left -= 1;
                }
                let mut right = i + 1;
                while right < bytes.len() && is_email_host_byte(bytes[right]) {
                    right += 1;
                }
                if left < i
                    && right > i + 1
                    && let Some(token) = corpus_lower.get(left..right)
                    && let Some(ids) = self.emails.get(token)
                {
                    matched.extend(ids.iter().copied());
                }
            }

            // 6. URL anchored at `http://` or `https://` with non-alphanumeric left boundary
            if check_urls
                && byte == Some(b'h')
                && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric())
                && let Some(tail) = corpus_lower.get(i..)
            {
                let scheme_len = if tail.starts_with("https://") {
                    Some(8)
                } else if tail.starts_with("http://") {
                    Some(7)
                } else {
                    None
                };
                if let Some(scheme_len) = scheme_len {
                    let rest_start = i + scheme_len;
                    let mut last_end = rest_start;
                    let mut terminated = false;
                    if let Some(rest) = corpus_lower.get(rest_start..) {
                        for (rel, ch) in rest.char_indices() {
                            let end = rest_start + rel;
                            let len = end - i;
                            if len > self.max_url_len {
                                terminated = true;
                                break;
                            }
                            if !is_url_right_cont_char(ch) {
                                if len >= self.min_url_len
                                    && let Some(token) = corpus_lower.get(i..end)
                                    && let Some(ids) = self.urls.get(token)
                                {
                                    matched.extend(ids.iter().copied());
                                }
                                if ch.is_whitespace() {
                                    terminated = true;
                                    break;
                                }
                            }
                            last_end = end + ch.len_utf8();
                        }
                    }
                    if !terminated {
                        let len = last_end - i;
                        if len >= self.min_url_len
                            && len <= self.max_url_len
                            && let Some(token) = corpus_lower.get(i..last_end)
                            && let Some(ids) = self.urls.get(token)
                        {
                            matched.extend(ids.iter().copied());
                        }
                    }
                }
            }
        }

        for &idx in &self.fallback {
            if let Some(ioc) = iocs.get(idx)
                && corpus_contains_ioc(corpus_lower, ioc)
            {
                matched.insert(idx);
            }
        }

        matched
    }
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
}

fn is_email_host_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_url_right_cont_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '?' | '=' | '&' | '%')
}

fn evaluate_text_matches(
    corpus: &str,
    kev_by_cve: &BTreeMap<String, &KevEntry>,
    stix_vulns_by_cve: &BTreeMap<String, Vec<&str>>,
    iocs: &[StixIoc],
    ioc_index: &StixIocIndex,
) -> MatchAccumulator {
    let mut candidate_cves = BTreeSet::new();
    extract_cve_ids_into(corpus, &mut candidate_cves);

    let mut matched_cves = BTreeSet::new();
    let mut reasons = BTreeSet::new();
    let mut in_kev = false;
    let mut ransomware_linked = false;
    let mut stix_vuln_matches = 0usize;

    for cve in candidate_cves {
        if let Some(kev_entry) = kev_by_cve.get(&cve) {
            in_kev = true;
            let is_ransomware = kev_entry.known_ransomware_campaign_use.is_known();
            if is_ransomware {
                ransomware_linked = true;
            }
            matched_cves.insert(cve.clone());
            reasons.insert(CtiMatchReason::KevListed {
                cve_id: cve.clone(),
                ransomware_campaign: is_ransomware,
            });
        }
        if let Some(stix_ids) = stix_vulns_by_cve.get(&cve) {
            matched_cves.insert(cve.clone());
            for stix_id in stix_ids {
                stix_vuln_matches += 1;
                reasons.insert(CtiMatchReason::StixVulnerability {
                    cve_id: cve.clone(),
                    stix_id: (*stix_id).to_string(),
                });
            }
        }
    }

    let mut matched_iocs_set = BTreeSet::new();
    let mut matched_ioc_kinds = BTreeSet::new();
    if !ioc_index.is_empty() {
        let corpus_lower = corpus.to_ascii_lowercase();
        for idx in ioc_index.collect_matching_indices(&corpus_lower, iocs) {
            if let Some(ioc) = iocs.get(idx) {
                matched_ioc_kinds.insert(ioc.kind);
                matched_iocs_set.insert(ioc.clone());
                reasons.insert(CtiMatchReason::StixIoc {
                    ioc_kind: ioc.kind,
                    value: ioc.value.clone(),
                    indicator_id: ioc.indicator_id.clone(),
                });
            }
        }
    }

    let mut priority_boost: u8 = 0;
    if in_kev {
        priority_boost = priority_boost.saturating_add(30);
    }
    if ransomware_linked {
        priority_boost = priority_boost.saturating_add(10);
    }
    if stix_vuln_matches > 0 {
        priority_boost = priority_boost.saturating_add(15);
    }
    if !matched_ioc_kinds.is_empty() {
        let ioc_points =
            u8::try_from(matched_ioc_kinds.len().saturating_mul(25).min(40)).unwrap_or(40);
        priority_boost = priority_boost.saturating_add(ioc_points);
    }
    priority_boost = priority_boost.min(100);

    MatchAccumulator {
        matched_cves: matched_cves.into_iter().collect(),
        matched_iocs: matched_iocs_set.into_iter().collect(),
        in_kev,
        ransomware_linked,
        stix_vuln_matches,
        priority_boost,
        reasons: reasons.into_iter().collect(),
    }
}

fn finding_base_severity_score(severity: &str) -> u8 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" => 65,
        "high" => 50,
        "medium" | "moderate" => 35,
        "low" => 20,
        _ => 10,
    }
}

fn corpus_contains_ioc(corpus_lower: &str, ioc: &StixIoc) -> bool {
    let needle = ioc.value.to_ascii_lowercase();
    if needle.is_empty() {
        return false;
    }

    let mut search_from = 0usize;
    while let Some(rel) = corpus_lower
        .get(search_from..)
        .and_then(|s| s.find(&needle))
    {
        let start = search_from + rel;
        let end = start + needle.len();
        let prev = corpus_lower
            .get(..start)
            .and_then(|s| s.chars().next_back());
        let next = corpus_lower.get(end..).and_then(|s| s.chars().next());

        let valid = match ioc.kind {
            StixIocKind::Ipv4 => {
                !prev.is_some_and(|c| c.is_ascii_digit() || c == '.')
                    && !next.is_some_and(|c| c.is_ascii_digit() || c == '.')
            }
            StixIocKind::Ipv6 => {
                !prev.is_some_and(|c| c.is_ascii_hexdigit() || c == ':')
                    && !next.is_some_and(|c| c.is_ascii_hexdigit() || c == ':')
            }
            StixIocKind::Domain => {
                let left_ok = match prev {
                    None => true,
                    Some('.') => true,
                    Some(c) => !c.is_ascii_alphanumeric() && c != '-',
                };
                let right_ok =
                    !next.is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
                left_ok && right_ok
            }
            StixIocKind::Sha256 | StixIocKind::Sha1 | StixIocKind::Md5 => {
                !prev.is_some_and(|c| c.is_ascii_hexdigit())
                    && !next.is_some_and(|c| c.is_ascii_hexdigit())
            }
            StixIocKind::Url => {
                let left_ok = !prev.is_some_and(|c| c.is_ascii_alphanumeric());
                let right_ok = !next.is_some_and(|c| {
                    c.is_ascii_alphanumeric()
                        || matches!(c, '/' | '-' | '_' | '.' | '?' | '=' | '&' | '%')
                });
                left_ok && right_ok
            }
            StixIocKind::Email => {
                !prev.is_some_and(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+')
                }) && !next.is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
            }
        };

        if valid {
            return true;
        }
        search_from = next_char_boundary(corpus_lower, start);
        if search_from >= corpus_lower.len() {
            break;
        }
    }

    false
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut next = idx.saturating_add(1);
    while next < s.len() && !s.is_char_boundary(next) {
        next += 1;
    }
    next
}

fn parse_bounded_json(json: &str) -> Result<Value, CtiError> {
    if json.len() > MAX_CTI_JSON_BYTES {
        return Err(CtiError::InputTooLarge {
            bytes: json.len(),
            max_bytes: MAX_CTI_JSON_BYTES,
        });
    }
    if json.trim().is_empty() {
        return Err(CtiError::EmptyInput);
    }
    serde_json::from_str(json).map_err(|err| CtiError::InvalidJson(err.to_string()))
}

fn required_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    context: &'static str,
    keys: &[&'static str],
) -> Result<&'a str, CtiError> {
    for &key in keys {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
    }
    Err(CtiError::MissingField {
        context,
        field: keys.first().copied().unwrap_or("unknown"),
    })
}

fn optional_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(val) = obj.get(key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn clean_field(raw: &str) -> String {
    raw.trim().chars().take(MAX_CTI_FIELD_CHARS).collect()
}

fn parse_ransomware_use(val: Option<&Value>) -> RansomwareCampaignUse {
    match val {
        Some(Value::Bool(true)) => RansomwareCampaignUse::Known,
        Some(Value::String(s)) if s.trim().eq_ignore_ascii_case("known") => {
            RansomwareCampaignUse::Known
        }
        _ => RansomwareCampaignUse::Unknown,
    }
}

fn parse_unit_interval_number(
    cve_id: &str,
    value: &Value,
    is_percentile: bool,
) -> Result<f64, CtiError> {
    let parsed = match value {
        Value::Number(n) => n.as_f64().unwrap_or(f64::NAN),
        Value::String(s) => s.trim().parse::<f64>().unwrap_or(f64::NAN),
        _ => f64::NAN,
    };
    if !parsed.is_finite() || !(0.0..=1.0).contains(&parsed) {
        return if is_percentile {
            Err(CtiError::InvalidEpssPercentile {
                cve_id: cve_id.to_string(),
                value: parsed,
            })
        } else {
            Err(CtiError::InvalidEpssScore {
                cve_id: cve_id.to_string(),
                value: parsed,
            })
        };
    }
    Ok(parsed)
}

/// Canonical `CVE-YYYY-NNNN` form of `raw`, or an error when it is not a CVE id.
pub fn normalize_cve_id(raw: &str) -> Result<String, CtiError> {
    let candidate = raw.trim().to_ascii_uppercase();
    if is_valid_cve_id(&candidate) {
        Ok(candidate)
    } else {
        Err(CtiError::InvalidCveId(raw.trim().to_string()))
    }
}

fn is_valid_cve_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, seq)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && seq.len() >= 4
        && seq.len() <= 8
        && seq.bytes().all(|b| b.is_ascii_digit())
}

fn extract_cve_ids_into(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i + 13 <= bytes.len() {
        let starts_cve = (bytes[i] == b'C' || bytes[i] == b'c')
            && (bytes[i + 1] == b'V' || bytes[i + 1] == b'v')
            && (bytes[i + 2] == b'E' || bytes[i + 2] == b'e')
            && bytes[i + 3] == b'-';
        let left_boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if starts_cve
            && left_boundary
            && bytes[i + 4..i + 8].iter().all(u8::is_ascii_digit)
            && bytes[i + 8] == b'-'
        {
            let mut end = i + 9;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let seq_len = end - (i + 9);
            let right_boundary = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if (4..=8).contains(&seq_len)
                && right_boundary
                && let Some(slice) = text.get(i..end)
            {
                out.insert(slice.to_ascii_uppercase());
                i = end;
                continue;
            }
        }
        i += 1;
    }
}

fn collect_string_array(val: Option<&Value>) -> Vec<String> {
    let Some(arr) = val.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut set = BTreeSet::new();
    for item in arr.iter().take(64) {
        if let Some(s) = item.as_str() {
            let cleaned = clean_field(s);
            if !cleaned.is_empty() {
                set.insert(cleaned);
            }
        }
    }
    set.into_iter().collect()
}

/// Extract normalized IOCs from a STIX 2.1 Cyber Observable pattern string.
fn extract_stix_pattern_iocs(indicator_id: &str, pattern: &str) -> Vec<StixIoc> {
    let mut out = BTreeSet::new();
    let bytes = pattern.as_bytes();
    let mut pos = 0usize;

    while pos < bytes.len() && out.len() < MAX_IOCS_PER_PATTERN {
        // Find an `=` operator followed by a quoted literal (`'...'` or `"..."`).
        let Some(eq_rel) = pattern.get(pos..).and_then(|s| s.find('=')) else {
            break;
        };
        let eq_idx = pos + eq_rel;

        // Extract the left-hand observable path token immediately before `=`.
        let lhs_prefix = pattern.get(..eq_idx).unwrap_or("").trim_end();
        let lhs_start = lhs_prefix
            .rfind(|c: char| c.is_ascii_whitespace() || matches!(c, '[' | '(' | ',' | ';'))
            .map_or(0, |idx| idx + 1);
        let lhs = lhs_prefix
            .get(lhs_start..)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        // Advance past `=` and whitespace to locate opening quote.
        let mut val_pos = eq_idx + 1;
        while val_pos < bytes.len() && bytes[val_pos].is_ascii_whitespace() {
            val_pos += 1;
        }
        if val_pos >= bytes.len() {
            break;
        }

        let quote = bytes[val_pos];
        if quote != b'\'' && quote != b'"' {
            pos = val_pos + 1;
            continue;
        }

        // Scan until matching unescaped closing quote.
        let content_start = val_pos + 1;
        let mut cursor = content_start;
        let mut literal = String::new();
        let mut closed = false;
        while cursor < bytes.len() {
            let ch_slice = pattern.get(cursor..).unwrap_or("");
            let Some(ch) = ch_slice.chars().next() else {
                break;
            };
            let ch_len = ch.len_utf8();
            if ch == '\\'
                && cursor + ch_len < bytes.len()
                && let Some(escaped) = pattern
                    .get(cursor + ch_len..)
                    .and_then(|s| s.chars().next())
            {
                literal.push(escaped);
                cursor += ch_len + escaped.len_utf8();
                continue;
            }
            if ch as u32 == u32::from(quote) {
                cursor += ch_len;
                closed = true;
                break;
            }
            literal.push(ch);
            cursor += ch_len;
        }

        pos = cursor;
        if !closed {
            break;
        }

        if let Some((kind, normalized)) = classify_stix_observable(&lhs, &literal) {
            out.insert(StixIoc {
                kind,
                value: normalized,
                indicator_id: indicator_id.to_string(),
            });
        }
    }

    out.into_iter().collect()
}

fn classify_stix_observable(lhs: &str, raw_value: &str) -> Option<(StixIocKind, String)> {
    let trimmed = raw_value.trim();
    if trimmed.is_empty() || trimmed.len() > 2_048 {
        return None;
    }

    if lhs.starts_with("ipv4-addr:value") {
        let addr: Ipv4Addr = trimmed.parse().ok()?;
        return Some((StixIocKind::Ipv4, addr.to_string()));
    }
    if lhs.starts_with("ipv6-addr:value") {
        let addr: Ipv6Addr = trimmed.parse().ok()?;
        return Some((StixIocKind::Ipv6, addr.to_string()));
    }
    if lhs.starts_with("domain-name:value") {
        let domain = trimmed.trim_end_matches('.').to_ascii_lowercase();
        if is_valid_domain(&domain) {
            return Some((StixIocKind::Domain, domain));
        }
        return None;
    }
    if lhs.starts_with("url:value") {
        let lower = trimmed.to_ascii_lowercase();
        if (lower.starts_with("http://") || lower.starts_with("https://"))
            && !trimmed.chars().any(char::is_whitespace)
        {
            return Some((StixIocKind::Url, trimmed.to_string()));
        }
        return None;
    }
    if lhs.starts_with("email-addr:value") {
        let email = trimmed.to_ascii_lowercase();
        if let Some((local, host)) = email.split_once('@')
            && !local.is_empty()
            && is_valid_domain(host)
        {
            return Some((StixIocKind::Email, email));
        }
        return None;
    }
    if lhs.starts_with("file:hashes.") {
        let hash_algo = lhs
            .trim_start_matches("file:hashes.")
            .trim_matches(|c| c == '\'' || c == '"');
        let lower_hex = trimmed.to_ascii_lowercase();
        if !lower_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if (hash_algo == "sha-256" || hash_algo == "sha256") && lower_hex.len() == 64 {
            return Some((StixIocKind::Sha256, lower_hex));
        }
        if (hash_algo == "sha-1" || hash_algo == "sha1") && lower_hex.len() == 40 {
            return Some((StixIocKind::Sha1, lower_hex));
        }
        if hash_algo == "md5" && lower_hex.len() == 32 {
            return Some((StixIocKind::Md5, lower_hex));
        }
    }

    None
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.len() < 3 || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{AssetKind, AssetNode};
    use serde_json::json;

    #[test]
    fn parses_cisa_kev_catalog_and_deduplicates_deterministically()
    -> Result<(), Box<dyn std::error::Error>> {
        let payload = json!({
            "title": "CISA Catalog of Known Exploited Vulnerabilities",
            "catalogVersion": "2026.04.01",
            "vulnerabilities": [
                {
                    "cveID": "cve-2024-3400",
                    "vendorProject": "Palo Alto Networks",
                    "product": "PAN-OS",
                    "vulnerabilityName": "PAN-OS Command Injection",
                    "dateAdded": "2024-04-12",
                    "dueDate": "2024-04-19",
                    "knownRansomwareCampaignUse": "Known",
                    "shortDescription": "OS command injection in GlobalProtect gateway."
                },
                {
                    "cveID": "CVE-2021-44228",
                    "vendorProject": "Apache",
                    "product": "Log4j2",
                    "vulnerabilityName": "Log4Shell RCE",
                    "dateAdded": "2021-12-10",
                    "dueDate": "2021-12-24",
                    "knownRansomwareCampaignUse": "Known"
                },
                {
                    "cveID": "CVE-2024-3400",
                    "vendorProject": "Duplicate",
                    "product": "Ignored",
                    "vulnerabilityName": "Duplicate",
                    "dateAdded": "2024-04-13",
                    "dueDate": "2024-04-20",
                    "knownRansomwareCampaignUse": "Unknown"
                }
            ]
        })
        .to_string();

        let entries = parse_kev_catalog(&payload)?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].cve_id, "CVE-2021-44228");
        assert_eq!(entries[1].cve_id, "CVE-2024-3400");
        assert_eq!(entries[1].vendor_project, "Palo Alto Networks");
        assert!(entries[1].known_ransomware_campaign_use.is_known());
        Ok(())
    }

    #[test]
    fn rejects_oversized_and_malformed_kev_catalogs() {
        let oversized = " ".repeat(MAX_CTI_JSON_BYTES + 1);
        assert!(matches!(
            parse_kev_catalog(&oversized),
            Err(CtiError::InputTooLarge { .. })
        ));
        assert!(matches!(
            parse_kev_catalog("   "),
            Err(CtiError::EmptyInput)
        ));

        let bad_cve = json!({
            "vulnerabilities": [{
                "cveID": "NOT-A-CVE",
                "vendorProject": "Acme",
                "product": "Widget",
                "vulnerabilityName": "Bug",
                "dateAdded": "2026-01-01",
                "dueDate": "2026-01-15",
                "knownRansomwareCampaignUse": "Unknown"
            }]
        })
        .to_string();
        assert!(matches!(
            parse_kev_catalog(&bad_cve),
            Err(CtiError::InvalidCveId(_))
        ));
    }

    #[test]
    fn parses_epss_feed_and_rejects_nan_inf_and_out_of_range()
    -> Result<(), Box<dyn std::error::Error>> {
        let valid = json!({
            "status": "OK",
            "data": [
                {
                    "cve": "CVE-2024-3400",
                    "epss": "0.97210",
                    "percentile": "0.99940",
                    "date": "2026-04-01"
                },
                {
                    "cve": "CVE-2023-23397",
                    "epss": 0.42,
                    "percentile": 0.88
                }
            ]
        })
        .to_string();

        let entries = parse_epss_feed(&valid)?;
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].cve_id, "CVE-2023-23397");
        assert!((entries[0].epss - 0.42).abs() < 1e-9);
        assert_eq!(entries[1].cve_id, "CVE-2024-3400");
        assert!((entries[1].epss - 0.97210).abs() < 1e-9);

        // Direct f64 validation rejects NaN, +/-Inf, negative, > 1.0
        assert!(validate_epss_probability("CVE-2024-0001", f64::NAN).is_err());
        assert!(validate_epss_probability("CVE-2024-0001", f64::INFINITY).is_err());
        assert!(validate_epss_probability("CVE-2024-0001", f64::NEG_INFINITY).is_err());
        assert!(validate_epss_probability("CVE-2024-0001", -0.001).is_err());
        assert!(validate_epss_probability("CVE-2024-0001", 1.001).is_err());

        for bad_epss in [json!("NaN"), json!("Infinity"), json!("-0.1"), json!(1.25)] {
            let payload = json!({
                "data": [{ "cve": "CVE-2024-3400", "epss": bad_epss }]
            })
            .to_string();
            assert!(matches!(
                parse_epss_feed(&payload),
                Err(CtiError::InvalidEpssScore { .. })
            ));
        }

        let bad_percentile = json!({
            "data": [{ "cve": "CVE-2024-3400", "epss": 0.5, "percentile": "1.5" }]
        })
        .to_string();
        assert!(matches!(
            parse_epss_feed(&bad_percentile),
            Err(CtiError::InvalidEpssPercentile { .. })
        ));
        Ok(())
    }

    #[test]
    fn parses_stix_2_1_bundle_and_extracts_iocs_and_entities()
    -> Result<(), Box<dyn std::error::Error>> {
        let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let bundle = json!({
            "type": "bundle",
            "id": "bundle--11111111-1111-4111-8111-111111111111",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--1",
                    "name": "C2 Beacon Infrastructure",
                    "pattern_type": "stix",
                    "pattern": format!(
                        "[ipv4-addr:value = '198.51.100.42' OR domain-name:value = 'c2.evil.example' OR url:value = 'https://c2.evil.example/gate' OR file:hashes.'SHA-256' = '{sha}']"
                    ),
                    "labels": ["malicious-activity", "c2"]
                },
                {
                    "type": "malware",
                    "id": "malware--1",
                    "name": "NightOwl Loader",
                    "is_family": true,
                    "malware_types": ["trojan", "downloader"]
                },
                {
                    "type": "threat-actor",
                    "id": "threat-actor--1",
                    "name": "Velvet Lynx",
                    "threat_actor_types": ["crime-syndicate"],
                    "aliases": ["UNC-9999"],
                    "sophistication": "advanced"
                },
                {
                    "type": "vulnerability",
                    "id": "vulnerability--1",
                    "name": "PAN-OS Gateway RCE",
                    "external_references": [
                        { "source_name": "cve", "external_id": "CVE-2024-3400" }
                    ]
                }
            ]
        })
        .to_string();

        let summary = parse_stix_bundle(&bundle)?;
        assert_eq!(summary.total_objects, 4);
        assert_eq!(summary.indicators.len(), 1);
        assert_eq!(summary.iocs.len(), 4);
        assert!(
            summary
                .iocs
                .iter()
                .any(|i| i.kind == StixIocKind::Ipv4 && i.value == "198.51.100.42")
        );
        assert!(
            summary
                .iocs
                .iter()
                .any(|i| i.kind == StixIocKind::Domain && i.value == "c2.evil.example")
        );
        assert!(
            summary
                .iocs
                .iter()
                .any(|i| i.kind == StixIocKind::Url && i.value == "https://c2.evil.example/gate")
        );
        assert!(
            summary
                .iocs
                .iter()
                .any(|i| i.kind == StixIocKind::Sha256 && i.value == sha)
        );
        assert_eq!(summary.malware.len(), 1);
        assert_eq!(summary.threat_actors.len(), 1);
        assert_eq!(summary.vulnerabilities.len(), 1);
        assert_eq!(summary.vulnerabilities[0].cve_ids, vec!["CVE-2024-3400"]);
        Ok(())
    }

    #[test]
    fn correlates_kev_and_stix_with_assets_and_findings_without_false_ip_matches()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut graph = AssetGraph::new();
        graph.upsert_node(AssetNode {
            id: "host:edge-gw".to_string(),
            kind: AssetKind::Host,
            label: "edge-gw.corp.local (198.51.100.42)".to_string(),
            metadata: json!({"cves": ["CVE-2024-3400"]}),
        });
        graph.upsert_node(AssetNode {
            id: "host:benign".to_string(),
            kind: AssetKind::Host,
            label: "benign (198.51.100.420) not-c2.evil.example".to_string(),
            metadata: json!({}),
        });

        let findings = vec![
            FindingRecord {
                id: "F-100".to_string(),
                title: "Command injection matching CVE-2024-3400".to_string(),
                severity: "high".to_string(),
                vuln_class: "CVE-2024-3400".to_string(),
                status: "verified".to_string(),
                asset_id: Some("host:edge-gw".to_string()),
                traffic_id: None,
                summary: "Observed callback to c2.evil.example from edge gateway.".to_string(),
                poc_script: None,
                created_at_ms: 1_700_000_000_000,
            },
            FindingRecord {
                id: "F-200".to_string(),
                title: "Missing HSTS header".to_string(),
                severity: "low".to_string(),
                vuln_class: "CWE-319".to_string(),
                status: "open".to_string(),
                asset_id: Some("host:benign".to_string()),
                traffic_id: None,
                summary: "Benign host does not match CTI.".to_string(),
                poc_script: None,
                created_at_ms: 1_700_000_000_100,
            },
        ];

        let kev = vec![KevEntry {
            cve_id: "CVE-2024-3400".to_string(),
            vendor_project: "Palo Alto Networks".to_string(),
            product: "PAN-OS".to_string(),
            vulnerability_name: "PAN-OS Command Injection".to_string(),
            date_added: "2024-04-12".to_string(),
            due_date: "2024-04-19".to_string(),
            known_ransomware_campaign_use: RansomwareCampaignUse::Known,
            short_description: None,
            required_action: None,
        }];

        let stix = parse_stix_bundle(
            &json!({
                "type": "bundle",
                "id": "bundle--corr-1",
                "objects": [
                    {
                        "type": "indicator",
                        "id": "indicator--corr-1",
                        "pattern_type": "stix",
                        "pattern": "[ipv4-addr:value = '198.51.100.42' OR domain-name:value = 'c2.evil.example']"
                    },
                    {
                        "type": "vulnerability",
                        "id": "vulnerability--corr-1",
                        "name": "CVE-2024-3400"
                    }
                ]
            })
            .to_string(),
        )?;

        let report = correlate_cti_with_assets(&graph, &findings, &kev, &stix);
        assert_eq!(report.matched_assets.len(), 1);
        assert_eq!(report.matched_assets[0].asset_id, "host:edge-gw");
        assert!(report.matched_assets[0].in_kev);
        assert!(report.matched_assets[0].ransomware_linked);
        assert_eq!(report.matched_assets[0].priority_boost, 80); // 30 KEV + 10 ransomware + 15 STIX vuln + 25 IPv4 IOC

        assert_eq!(report.matched_findings.len(), 1);
        assert_eq!(report.matched_findings[0].finding_id, "F-100");
        assert_eq!(report.matched_findings[0].priority_boost, 95); // 30 + 10 + 15 + 40 (2 IOC kinds capped at 40)
        assert_eq!(report.matched_findings[0].recommended_priority_score, 100);
        assert_eq!(report.matched_cve_ids, vec!["CVE-2024-3400"]);
        assert_eq!(report.kev_hit_count, 2);
        assert_eq!(report.ransomware_kev_hit_count, 2);
        Ok(())
    }

    #[test]
    fn stix_handles_utf8_ipv6_email_hashes_and_rejects_invalid_bundle()
    -> Result<(), Box<dyn std::error::Error>> {
        let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        let md5 = "d41d8cd98f00b204e9800998ecf8427e";
        let bundle = json!({
            "type": "bundle",
            "id": "bundle--utf8",
            "objects": [
                {
                    "type": "indicator",
                    "id": "indicator--utf8",
                    "name": "UTF-8 安全 indicator",
                    "pattern_type": "stix",
                    "pattern": format!(
                        "[ipv6-addr:value = '2001:db8::1' OR email-addr:value = 'ops@evil.example' OR file:hashes.'SHA-1' = '{sha1}' OR file:hashes.MD5 = '{md5}']"
                    )
                }
            ]
        })
        .to_string();

        let summary = parse_stix_bundle(&bundle)?;
        assert_eq!(summary.iocs.len(), 4);
        assert!(
            summary
                .iocs
                .iter()
                .any(|i| i.kind == StixIocKind::Ipv6 && i.value == "2001:db8::1")
        );
        assert!(
            summary
                .iocs
                .iter()
                .any(|i| i.kind == StixIocKind::Email && i.value == "ops@evil.example")
        );
        assert!(
            summary
                .iocs
                .iter()
                .any(|i| i.kind == StixIocKind::Sha1 && i.value == sha1)
        );
        assert!(
            summary
                .iocs
                .iter()
                .any(|i| i.kind == StixIocKind::Md5 && i.value == md5)
        );

        let wrong_type =
            json!({ "type": "indicator", "id": "indicator--x", "objects": [] }).to_string();
        assert!(matches!(
            parse_stix_bundle(&wrong_type),
            Err(CtiError::InvalidStixBundle(_))
        ));
        Ok(())
    }

    #[test]
    fn indexed_correlation_preserves_exact_boundary_semantics_across_all_ioc_kinds()
    -> Result<(), Box<dyn std::error::Error>> {
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        let md5 = "d41d8cd98f00b204e9800998ecf8427e";
        let stix = parse_stix_bundle(
            &json!({
                "type": "bundle",
                "id": "bundle--all-kinds",
                "objects": [
                    {
                        "type": "indicator",
                        "id": "indicator--all-kinds",
                        "pattern_type": "stix",
                        "pattern": format!(
                            "[ipv4-addr:value = '198.51.100.42' OR ipv6-addr:value = '2001:db8::1' OR domain-name:value = 'c2.evil.example' OR url:value = 'https://gate.other.example/beacon?x=1' OR email-addr:value = 'ops+alert@evil.example' OR file:hashes.'SHA-256' = '{sha256}' OR file:hashes.'SHA-1' = '{sha1}' OR file:hashes.MD5 = '{md5}']"
                        )
                    }
                ]
            })
            .to_string(),
        )?;

        let mut graph = AssetGraph::new();
        graph.upsert_node(AssetNode {
            id: "host:matched".to_string(),
            kind: AssetKind::Host,
            label: "beacon via sub.c2.evil.example [2001:db8::1] 198.51.100.42".to_string(),
            metadata: json!({
                "url": "(https://gate.other.example/beacon?x=1)#frag",
                "contact": "mailto:ops+alert@evil.example;",
                "hashes": [sha256, sha1, md5]
            }),
        });
        graph.upsert_node(AssetNode {
            id: "host:near-miss".to_string(),
            kind: AssetKind::Host,
            label: "198.51.100.420 2001:db8::10 not-c2.evil.example c2.evil.example.corp"
                .to_string(),
            metadata: json!({
                "url": "https://gate.other.example/beacon?x=12 xhttps://gate.other.example/beacon?x=1",
                "contact": "xops+alert@evil.example ops+alert@evil.example.org",
                "hashes": [format!("{sha256}a"), format!("0{sha1}"), format!("{md5}f")]
            }),
        });

        let report = correlate_cti_with_assets(&graph, &[], &[], &stix);
        assert_eq!(report.matched_assets.len(), 1);
        assert_eq!(report.matched_assets[0].asset_id, "host:matched");
        assert_eq!(report.matched_assets[0].matched_iocs.len(), 8);

        // Verify indexed matching agrees identically with linear `corpus_contains_ioc`.
        let index = StixIocIndex::build(&stix.iocs);
        let sample_corpora = [
            "sub.c2.evil.example [2001:db8::1] (https://gate.other.example/beacon?x=1)安全",
            "198.51.100.420 2001:db8::10 not-c2.evil.example https://gate.other.example/beacon?x=12",
            "mailto:ops+alert@evil.example and 198.51.100.42",
        ];
        for raw in sample_corpora {
            let lower = raw.to_ascii_lowercase();
            let indexed = index.collect_matching_indices(&lower, &stix.iocs);
            let linear: BTreeSet<usize> = stix
                .iocs
                .iter()
                .enumerate()
                .filter_map(|(idx, ioc)| corpus_contains_ioc(&lower, ioc).then_some(idx))
                .collect();
            assert_eq!(indexed, linear, "mismatch on corpus: {raw}");
        }
        Ok(())
    }

    #[test]
    fn correlates_2000_stix_iocs_against_200_assets_within_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut iocs = Vec::with_capacity(2_000);
        for i in 0..2_000usize {
            let (kind, value) = match i % 5 {
                0 => (
                    StixIocKind::Ipv4,
                    format!("198.51.{}.{}", (i / 250) % 250, (i % 250) + 1),
                ),
                1 => (StixIocKind::Domain, format!("ioc-{i}.bad.example")),
                2 => (
                    StixIocKind::Url,
                    format!("https://ioc-{i}.bad.example/beacon/{i}"),
                ),
                3 => (StixIocKind::Email, format!("actor{i}@bad.example")),
                _ => (StixIocKind::Sha256, format!("{i:064x}")),
            };
            iocs.push(StixIoc {
                kind,
                value,
                indicator_id: format!("indicator--{i:04}"),
            });
        }

        let stix = StixBundleSummary {
            bundle_id: "bundle--scale-2000".to_string(),
            total_objects: 2_000,
            indicators: Vec::new(),
            malware: Vec::new(),
            threat_actors: Vec::new(),
            vulnerabilities: Vec::new(),
            iocs,
        };

        let mut graph = AssetGraph::new();
        for a in 0..200usize {
            let (label, metadata) = if a < 20 {
                // Plant real matches across all 5 IOC families on the first 20 assets.
                let idx = a * 5;
                (
                    format!(
                        "asset-{a} 198.51.{}.{} sub.ioc-{}.bad.example",
                        (idx / 250) % 250,
                        (idx % 250) + 1,
                        idx + 1
                    ),
                    json!({
                        "url": format!("https://ioc-{}.bad.example/beacon/{}", idx + 2, idx + 2),
                        "owner": format!("actor{}@bad.example", idx + 3),
                        "sha256": format!("{:064x}", idx + 4),
                    }),
                )
            } else {
                (
                    format!(
                        "benign-asset-{a}.corp.internal 10.0.{}.{}",
                        a / 250,
                        a % 250
                    ),
                    json!({
                        "url": format!("https://service-{a}.corp.internal/health"),
                        "owner": format!("ops-{a}@corp.internal"),
                    }),
                )
            };
            graph.upsert_node(AssetNode {
                id: format!("host:asset-{a:03}"),
                kind: AssetKind::Host,
                label,
                metadata,
            });
        }

        let started = std::time::Instant::now();
        let report = correlate_cti_with_assets(&graph, &[], &[], &stix);
        let elapsed = started.elapsed();

        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "expected 2,000 IOCs x 200 assets to correlate in <1s, took {elapsed:?}"
        );
        assert_eq!(report.matched_assets.len(), 20);
        assert_eq!(report.stix_ioc_hit_count, 100);
        Ok(())
    }
}
