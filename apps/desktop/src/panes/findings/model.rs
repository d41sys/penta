//! Pure domain logic for the Findings pane: issue enrichment & joining, triage/severity filtering,
//! PoC URL extraction, retest verdict classification, passive alert promotion, coverage ledger
//! validation, and redacted multi-format report export.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use penta_agent::{CANONICAL_COVERAGE_OUTCOMES, CoverageOutcome, compute_finding_fingerprint};
use penta_core::{
    CoverageEntryRecord, FindingEvidenceRecord, FindingRecord, FindingRetestRecord,
    FindingTriageRecord, PassiveAlertRecord, WorkspaceStore, default_cvss4_for_finding,
    enrich_findings, export_executive_report_html, export_findings_csv, export_findings_json,
    export_findings_markdown, export_findings_sarif,
};
use penta_protect::SecretScanner;
use penta_proxy::ReplayResponse;
use serde_json::json;

use crate::host::now_ms;

/// Sub-tabs of the Findings pane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FindingsTab {
    #[default]
    Issues,
    PassiveAlerts,
    Coverage,
    Export,
}

impl FindingsTab {
    pub const ALL: [FindingsTab; 4] = [
        FindingsTab::Issues,
        FindingsTab::PassiveAlerts,
        FindingsTab::Coverage,
        FindingsTab::Export,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            FindingsTab::Issues => "Issues",
            FindingsTab::PassiveAlerts => "Passive Alerts",
            FindingsTab::Coverage => "Coverage Ledger",
            FindingsTab::Export => "Export",
        }
    }
}

/// Severity filter values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SeverityFilter {
    #[default]
    All,
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl SeverityFilter {
    pub const ALL: [SeverityFilter; 6] = [
        SeverityFilter::All,
        SeverityFilter::Critical,
        SeverityFilter::High,
        SeverityFilter::Medium,
        SeverityFilter::Low,
        SeverityFilter::Info,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            SeverityFilter::All => "All",
            SeverityFilter::Critical => "Critical",
            SeverityFilter::High => "High",
            SeverityFilter::Medium => "Medium",
            SeverityFilter::Low => "Low",
            SeverityFilter::Info => "Info",
        }
    }

    pub fn matches(self, severity: &str) -> bool {
        let s = severity.trim().to_ascii_lowercase();
        match self {
            SeverityFilter::All => true,
            SeverityFilter::Critical => matches!(s.as_str(), "critical" | "crit"),
            SeverityFilter::High => s == "high",
            SeverityFilter::Medium => matches!(s.as_str(), "medium" | "med"),
            SeverityFilter::Low => s == "low",
            SeverityFilter::Info => !matches!(
                s.as_str(),
                "critical" | "crit" | "high" | "medium" | "med" | "low"
            ),
        }
    }
}

/// Canonical triage states supported by `WorkspaceStore::set_findings_triage_state`.
pub const TRIAGE_STATES: [&str; 5] = [
    "pending",
    "confirmed",
    "false_positive",
    "fixed",
    "duplicate",
];

pub fn triage_label(state: &str) -> &'static str {
    match state.trim().to_ascii_lowercase().as_str() {
        "confirmed" => "Confirmed",
        "false_positive" => "False positive",
        "fixed" => "Fixed",
        "duplicate" => "Duplicate",
        _ => "New",
    }
}

/// Triage filter option (`All` or one of the 5 triage states).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TriageFilter {
    #[default]
    All,
    Pending,
    Confirmed,
    FalsePositive,
    Fixed,
    Duplicate,
}

impl TriageFilter {
    pub const ALL: [TriageFilter; 6] = [
        TriageFilter::All,
        TriageFilter::Pending,
        TriageFilter::Confirmed,
        TriageFilter::FalsePositive,
        TriageFilter::Fixed,
        TriageFilter::Duplicate,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            TriageFilter::All => "All states",
            TriageFilter::Pending => "New",
            TriageFilter::Confirmed => "Confirmed",
            TriageFilter::FalsePositive => "False positive",
            TriageFilter::Fixed => "Fixed",
            TriageFilter::Duplicate => "Duplicate",
        }
    }

    pub fn matches(self, state: &str) -> bool {
        match self {
            TriageFilter::All => true,
            TriageFilter::Pending => state.eq_ignore_ascii_case("pending") || state.is_empty(),
            TriageFilter::Confirmed => state.eq_ignore_ascii_case("confirmed"),
            TriageFilter::FalsePositive => state.eq_ignore_ascii_case("false_positive"),
            TriageFilter::Fixed => state.eq_ignore_ascii_case("fixed"),
            TriageFilter::Duplicate => state.eq_ignore_ascii_case("duplicate"),
        }
    }
}

/// PoE levels selectable in triage and evidence binding.
pub const POE_LEVELS: [&str; 5] = ["L0", "L1", "L2", "L3", "L4"];

/// Multi-format export choices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExportFormat {
    #[default]
    Html,
    Markdown,
    Json,
    Csv,
    Sarif,
}

impl ExportFormat {
    pub const ALL: [ExportFormat; 5] = [
        ExportFormat::Html,
        ExportFormat::Markdown,
        ExportFormat::Json,
        ExportFormat::Csv,
        ExportFormat::Sarif,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            ExportFormat::Html => "HTML Executive Report",
            ExportFormat::Markdown => "Markdown",
            ExportFormat::Json => "JSON",
            ExportFormat::Csv => "CSV",
            ExportFormat::Sarif => "SARIF",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            ExportFormat::Html => "html",
            ExportFormat::Markdown => "md",
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
            ExportFormat::Sarif => "sarif",
        }
    }

    pub const fn code_language(self) -> &'static str {
        match self {
            ExportFormat::Html => "html",
            ExportFormat::Markdown => "markdown",
            ExportFormat::Json | ExportFormat::Sarif => "json",
            ExportFormat::Csv => "text",
        }
    }

    pub fn default_filename(self, timestamp_ms: i64) -> String {
        let secs = (timestamp_ms / 1000).max(0);
        format!("penta-findings-{secs}.{}", self.extension())
    }
}

/// Rendered & redacted export output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedactedExport {
    pub format: ExportFormat,
    pub content: String,
    pub secrets_redacted: usize,
    pub findings_count: usize,
}

/// One finding joined with its triage metadata, bound evidence, retests, primary proof location,
/// CVSS v4.0 score, and deterministic fingerprint.
#[derive(Clone, Debug, PartialEq)]
pub struct IssueRow {
    pub finding: FindingRecord,
    pub triage_state: String,
    pub poe_level: String,
    pub verification_note: String,
    pub fingerprint: String,
    pub host: Option<String>,
    pub path: Option<String>,
    pub evidence: Vec<FindingEvidenceRecord>,
    pub retests: Vec<FindingRetestRecord>,
    pub cvss_score: f64,
    pub cvss_vector: String,
}

impl IssueRow {
    pub fn location_label(&self) -> String {
        match (&self.host, &self.path) {
            (Some(h), Some(p)) => format!("{h}{p}"),
            (Some(h), None) => h.clone(),
            _ => self
                .finding
                .asset_id
                .clone()
                .unwrap_or_else(|| "workspace".to_string()),
        }
    }
}

/// Where a severity sorts: critical first, anything off the scale with info, last.
pub fn severity_rank(severity: &str) -> u8 {
    match severity.trim().to_ascii_lowercase().as_str() {
        "critical" | "crit" => 0,
        "high" => 1,
        "medium" | "med" => 2,
        "low" => 3,
        _ => 4,
    }
}

/// Build joined [`IssueRow`] items from the workspace store, mirroring `issues_cmds::list_issues`,
/// most severe first (the store's order kept within a severity).
pub fn load_issue_rows(store: &WorkspaceStore) -> Result<Vec<IssueRow>, String> {
    let findings = store.list_findings().map_err(|e| e.to_string())?;
    let mut triages: HashMap<String, FindingTriageRecord> = store
        .list_finding_triages()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|t| (t.finding_id.clone(), t))
        .collect();
    let mut evidence_map: HashMap<String, Vec<FindingEvidenceRecord>> = HashMap::new();
    for ev in store
        .list_finding_evidence(None)
        .map_err(|e| e.to_string())?
    {
        evidence_map
            .entry(ev.finding_id.clone())
            .or_default()
            .push(ev);
    }
    let mut retest_map: HashMap<String, Vec<FindingRetestRecord>> = HashMap::new();
    for rt in store
        .list_finding_retests(None)
        .map_err(|e| e.to_string())?
    {
        retest_map
            .entry(rt.finding_id.clone())
            .or_default()
            .push(rt);
    }
    let mut locations: BTreeMap<i64, Option<(String, String)>> = BTreeMap::new();

    let mut rows = findings
        .into_iter()
        .map(|finding| {
            let location = match finding.traffic_id {
                Some(id) => match locations.get(&id) {
                    Some(hit) => hit.clone(),
                    None => {
                        let hit = store
                            .get_traffic_by_id(id)
                            .map_err(|e| e.to_string())?
                            .map(|r| (r.host, r.path));
                        locations.insert(id, hit.clone());
                        hit
                    }
                },
                None => None,
            };
            let (host, path) = location.unzip();
            let triage = triages.remove(&finding.id);
            let poc_req = finding
                .poc_script
                .as_deref()
                .and_then(extract_request_from_poc);
            let computed_fp = compute_finding_fingerprint(
                &finding.vuln_class,
                finding.asset_id.as_deref().unwrap_or(""),
                poc_req
                    .as_ref()
                    .map(|(_, url)| url.as_str())
                    .or(path.as_deref())
                    .unwrap_or(&finding.title),
            );
            let (triage_state, poe_level, verification_note, fingerprint) = match triage {
                Some(t) => (
                    if t.triage_status.trim().is_empty() {
                        "pending".to_string()
                    } else {
                        t.triage_status
                    },
                    if t.poe_level.trim().is_empty() {
                        "L1".to_string()
                    } else {
                        t.poe_level
                    },
                    t.verification_note,
                    if t.fingerprint.trim().is_empty() {
                        computed_fp
                    } else {
                        t.fingerprint
                    },
                ),
                None => (
                    "pending".to_string(),
                    "L1".to_string(),
                    String::new(),
                    computed_fp,
                ),
            };
            let cvss = default_cvss4_for_finding(&finding.vuln_class, &finding.severity);
            let evidence = evidence_map.remove(&finding.id).unwrap_or_default();
            let retests = retest_map.remove(&finding.id).unwrap_or_default();
            Ok(IssueRow {
                finding,
                triage_state,
                poe_level,
                verification_note,
                fingerprint,
                host,
                path,
                evidence,
                retests,
                cvss_score: cvss.score,
                cvss_vector: cvss.vector,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    rows.sort_by_key(|row| severity_rank(&row.finding.severity));
    Ok(rows)
}

/// Filter issue rows by severity, triage state, and search text.
pub fn filter_issues<'a>(
    issues: &'a [IssueRow],
    sev: SeverityFilter,
    triage: TriageFilter,
    query: &str,
) -> Vec<&'a IssueRow> {
    let needle = query.trim().to_ascii_lowercase();
    issues
        .iter()
        .filter(|row| {
            sev.matches(&row.finding.severity)
                && triage.matches(&row.triage_state)
                && (needle.is_empty()
                    || row.finding.title.to_ascii_lowercase().contains(&needle)
                    || row
                        .finding
                        .vuln_class
                        .to_ascii_lowercase()
                        .contains(&needle)
                    || row.finding.id.to_ascii_lowercase().contains(&needle)
                    || row.finding.summary.to_ascii_lowercase().contains(&needle)
                    || row.location_label().to_ascii_lowercase().contains(&needle))
        })
        .collect()
}

/// Filter passive alerts by search query.
pub fn filter_passive_alerts<'a>(
    alerts: &'a [PassiveAlertRecord],
    query: &str,
) -> Vec<&'a PassiveAlertRecord> {
    let needle = query.trim().to_ascii_lowercase();
    if needle.is_empty() {
        return alerts.iter().collect();
    }
    alerts
        .iter()
        .filter(|a| {
            a.title.to_ascii_lowercase().contains(&needle)
                || a.rule_id.to_ascii_lowercase().contains(&needle)
                || a.host.to_ascii_lowercase().contains(&needle)
                || a.path.to_ascii_lowercase().contains(&needle)
                || a.evidence.to_ascii_lowercase().contains(&needle)
                || a.severity.to_ascii_lowercase().contains(&needle)
        })
        .collect()
}

/// Extract `(method, url)` from a PoC command or script (e.g. `curl -X POST https://...`).
pub fn extract_request_from_poc(poc: &str) -> Option<(String, String)> {
    let start = poc.find("https://").or_else(|| poc.find("http://"))?;
    let rest = &poc[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ')' | '`' | ';'))
        .unwrap_or(rest.len());
    let url = rest[..end].trim().to_string();
    if url.is_empty() {
        return None;
    }
    let method = extract_curl_method(poc).unwrap_or_else(|| {
        if poc.contains(" -d ") || poc.contains(" --data ") || poc.contains(" --data-raw ") {
            "POST".to_string()
        } else {
            "GET".to_string()
        }
    });
    Some((method, url))
}

fn extract_curl_method(poc: &str) -> Option<String> {
    let tokens: Vec<&str> = poc.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if matches!(pair[0], "-X" | "--request") {
            let m = pair[1]
                .trim_matches(|c: char| matches!(c, '\'' | '"'))
                .to_ascii_uppercase();
            if !m.is_empty() && m.chars().all(|c| c.is_ascii_alphabetic()) {
                return Some(m);
            }
        }
    }
    None
}

/// Classify a finding retest HTTP response into `reproduced`, `fixed`, or `inconclusive`.
pub fn classify_retest_status(
    status_code: u16,
    body_len: usize,
    duration_ms: u64,
) -> (&'static str, String) {
    if status_code == 429 || status_code >= 500 {
        (
            "inconclusive",
            format!(
                "Retest returned HTTP {status_code} ({body_len} bytes in {duration_ms} ms) — transient or server error, verdict inconclusive."
            ),
        )
    } else if status_code >= 400 {
        (
            "fixed",
            format!(
                "Retest returned HTTP {status_code} ({body_len} bytes in {duration_ms} ms) — vulnerability no longer reproduces."
            ),
        )
    } else {
        (
            "reproduced",
            format!(
                "Retest still succeeded with HTTP {status_code} ({body_len} bytes in {duration_ms} ms)."
            ),
        )
    }
}

/// Build a redacted JSON evidence blob from a replay response.
pub fn build_retest_evidence_blob(resp: &ReplayResponse) -> Vec<u8> {
    let payload = json!({
        "traffic_id": resp.traffic_id,
        "status_code": resp.status_code,
        "duration_ms": resp.duration_ms,
        "headers": resp.headers,
        "body_utf8": resp.body_utf8,
    });
    let rendered =
        serde_json::to_string_pretty(&payload).unwrap_or_else(|_| resp.body_utf8.clone());
    SecretScanner::new()
        .redact_text_for_export(&rendered)
        .0
        .into_bytes()
}

/// Promote a passive alert to a Finding + Triage + Evidence binding (deduplicating by fingerprint),
/// mirroring `promote_passive_alert_in_store` in the Tauri host.
pub fn promote_passive_alert_in_store(
    store: &WorkspaceStore,
    alert_id: i64,
) -> Result<(FindingRecord, bool), String> {
    let alerts = store.list_passive_alerts(500).map_err(|e| e.to_string())?;
    let alert = alerts
        .into_iter()
        .find(|a| a.id == alert_id)
        .ok_or_else(|| format!("passive alert #{alert_id} not found"))?;
    let fp = compute_finding_fingerprint(&alert.rule_id, &alert.host, &alert.path);

    if let Some(existing_fid) = store
        .find_finding_by_fingerprint(&fp)
        .map_err(|e| e.to_string())?
        && let Some(existing_finding) = store
            .list_findings()
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|f| f.id == existing_fid)
    {
        store
            .mark_passive_alert_promoted(alert_id, &existing_finding.id)
            .map_err(|e| e.to_string())?;
        return Ok((existing_finding, false));
    }

    let fid = format!(
        "passive-{}-{}",
        alert.rule_id.to_ascii_lowercase(),
        alert.id
    );
    let ts = now_ms();
    let rec = FindingRecord {
        id: fid.clone(),
        title: alert.title.clone(),
        severity: alert.severity.clone(),
        vuln_class: alert.rule_id.clone(),
        status: "candidate".to_string(),
        asset_id: Some(format!("origin:{}", alert.host)),
        traffic_id: alert.traffic_id,
        summary: alert.evidence.clone(),
        poc_script: None,
        created_at_ms: ts,
    };
    store.upsert_finding(&rec).map_err(|e| e.to_string())?;
    store
        .upsert_finding_triage(&FindingTriageRecord {
            finding_id: fid.clone(),
            fingerprint: fp,
            poe_level: "L2".to_string(),
            triage_status: "pending".to_string(),
            verification_note: "Promoted from live Passive Security Scanner.".to_string(),
            updated_at_ms: ts,
        })
        .map_err(|e| e.to_string())?;
    if let Some(tid) = alert.traffic_id {
        store
            .bind_finding_evidence(&FindingEvidenceRecord {
                id: 0,
                finding_id: fid.clone(),
                traffic_id: tid,
                poe_level: "L2".to_string(),
                note: alert.evidence,
                created_at_ms: ts,
            })
            .map_err(|e| e.to_string())?;
    }
    store
        .mark_passive_alert_promoted(alert_id, &fid)
        .map_err(|e| e.to_string())?;
    Ok((rec, true))
}

/// Validate a coverage ledger entry using `penta_agent::CoverageOutcome::parse`.
pub fn validate_coverage_entry(
    id: String,
    surface: String,
    risk_area: String,
    outcome: &str,
    evidence: String,
    reason: String,
) -> Result<CoverageEntryRecord, String> {
    let Some(parsed) = CoverageOutcome::parse(outcome) else {
        return Err(format!(
            "unknown coverage outcome '{outcome}': expected one of {}",
            CANONICAL_COVERAGE_OUTCOMES.join(", ")
        ));
    };
    if surface.trim().is_empty() {
        return Err("coverage surface must not be empty".to_string());
    }
    let risk_area = if risk_area.trim().is_empty() {
        "General".to_string()
    } else {
        risk_area.trim().to_string()
    };
    Ok(CoverageEntryRecord {
        id,
        surface: surface.trim().to_string(),
        risk_area,
        outcome: parsed.as_str().to_string(),
        evidence: evidence.trim().to_string(),
        reason: reason.trim().to_string(),
        updated_at_ms: now_ms(),
    })
}

/// Upsert finding triage while preserving any existing fingerprint.
pub fn upsert_finding_triage_preserving_fingerprint(
    store: &WorkspaceStore,
    finding_id: String,
    poe_level: String,
    triage_status: String,
    verification_note: String,
) -> Result<FindingTriageRecord, String> {
    if !TRIAGE_STATES.contains(&triage_status.as_str()) {
        return Err(format!("unknown triage state '{triage_status}'"));
    }
    let existing_fp = store
        .list_finding_triages()
        .map_err(|e| e.to_string())?
        .into_iter()
        .find(|t| t.finding_id == finding_id)
        .map(|t| t.fingerprint)
        .filter(|fp| !fp.is_empty())
        .unwrap_or_default();
    let rec = FindingTriageRecord {
        finding_id,
        fingerprint: existing_fp,
        poe_level,
        triage_status,
        verification_note,
        updated_at_ms: now_ms(),
    };
    store
        .upsert_finding_triage(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

/// Render workspace findings in `format` and ALWAYS pass through `SecretScanner::redact_text_for_export`.
pub fn render_redacted_export(
    store: &WorkspaceStore,
    workspace_name: &str,
    format: ExportFormat,
) -> Result<RedactedExport, String> {
    let findings = store.list_findings().map_err(|e| e.to_string())?;
    let triages = store.list_finding_triages().map_err(|e| e.to_string())?;
    let evidence = store
        .list_finding_evidence(None)
        .map_err(|e| e.to_string())?;
    let enriched = enrich_findings(&findings, &triages, &evidence);
    let rendered = match format {
        ExportFormat::Html => {
            let coverage = store
                .list_coverage_entries()
                .map_err(|e| format!("list coverage entries: {e}"))?;
            let passive = store
                .list_passive_alerts(500)
                .map_err(|e| format!("list passive alerts: {e}"))?;
            export_executive_report_html(workspace_name, &enriched, &coverage, &passive)
        }
        ExportFormat::Markdown => export_findings_markdown(&enriched),
        ExportFormat::Json => export_findings_json(&enriched),
        ExportFormat::Csv => export_findings_csv(&enriched),
        ExportFormat::Sarif => export_findings_sarif(&enriched),
    };
    let (redacted, secrets_redacted) = SecretScanner::new().redact_text_for_export(&rendered);
    Ok(RedactedExport {
        format,
        content: redacted,
        secrets_redacted,
        findings_count: findings.len(),
    })
}

const REPORT_EXTENSIONS: &[&str] = &["html", "md", "json", "csv", "sarif"];
const MAX_REPORT_NAME_LEN: usize = 120;

/// Validate a plain report filename inside `<workspace_dir>/reports/` to prevent path traversal.
pub fn validated_report_path(workspace_dir: &Path, file_name: &str) -> Result<PathBuf, String> {
    let valid_chars = file_name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let extension_ok = file_name
        .rsplit_once('.')
        .is_some_and(|(stem, ext)| !stem.is_empty() && REPORT_EXTENSIONS.contains(&ext));
    if !valid_chars
        || !extension_ok
        || file_name.starts_with('.')
        || file_name.contains("..")
        || file_name.len() > MAX_REPORT_NAME_LEN
    {
        return Err(format!(
            "report file name '{file_name}' must be a plain name ending in .html, .md, .json, .csv, or .sarif"
        ));
    }
    Ok(workspace_dir.join("reports").join(file_name))
}
