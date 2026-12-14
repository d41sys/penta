//! Pure domain logic for the Findings pane: issue enrichment & joining, triage/severity/lane
//! filtering, PoC URL extraction, retest verdict classification, passive alert promotion,
//! coverage ledger validation, the exploitation queue, SLA due dates and MTTR, and redacted
//! multi-format report export.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use penta_agent::{
    CANONICAL_COVERAGE_OUTCOMES, CoverageOutcome, OwaspTop10, compute_finding_fingerprint,
    owasp_top10_for_cwe, owasp_top10_for_vuln_class,
};
use penta_core::{
    AttestationInput, CoverageEntryRecord, ExportRedactor, FindingEvidenceRecord, FindingLane,
    FindingRecord, FindingRetestRecord, FindingTriageRecord, PassiveAlertRecord, SlaPolicy,
    WorkspaceStore, default_cvss4_for_finding, enrich_findings, enrich_findings_with_retests,
    export_attestation_markdown, export_executive_report_html, export_findings_csv,
    export_findings_json, export_findings_markdown, export_findings_pdf, export_findings_sarif,
    finding_is_open, redact_enriched_findings,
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
    Queue,
    PassiveAlerts,
    Coverage,
    Export,
}

impl FindingsTab {
    pub const ALL: [FindingsTab; 5] = [
        FindingsTab::Issues,
        FindingsTab::Queue,
        FindingsTab::PassiveAlerts,
        FindingsTab::Coverage,
        FindingsTab::Export,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            FindingsTab::Issues => "Issues",
            FindingsTab::Queue => "Exploitation queue",
            FindingsTab::PassiveAlerts => "Passive alerts",
            FindingsTab::Coverage => "Coverage",
            FindingsTab::Export => "Export",
        }
    }
}

/// The severity buckets the filter shows or hides, most severe first.
pub const SEVERITIES: [&str; 5] = ["Critical", "High", "Medium", "Low", "Info"];

/// Which of [`SEVERITIES`] `severity` falls in: anything off the scale is info.
pub fn severity_bucket(severity: &str) -> usize {
    usize::from(severity_rank(severity))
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

/// Which of [`TRIAGE_STATES`] `state` is: an empty or unknown state is new (`pending`).
pub fn triage_bucket(state: &str) -> usize {
    let s = state.trim().to_ascii_lowercase();
    TRIAGE_STATES.iter().position(|&t| t == s).unwrap_or(0)
}

/// PoE levels selectable in triage and evidence binding.
pub const POE_LEVELS: [&str; 5] = ["L0", "L1", "L2", "L3", "L4"];

/// The lanes the filter shows or hides, in [`FindingLane::ALL`] order.
pub fn lane_bucket(lane: FindingLane) -> usize {
    FindingLane::ALL
        .iter()
        .position(|&l| l == lane)
        .unwrap_or(0)
}

/// Multi-format export choices.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExportFormat {
    #[default]
    Html,
    Markdown,
    Json,
    Csv,
    Sarif,
    Pdf,
    Attestation,
}

impl ExportFormat {
    pub const ALL: [ExportFormat; 7] = [
        ExportFormat::Html,
        ExportFormat::Pdf,
        ExportFormat::Markdown,
        ExportFormat::Json,
        ExportFormat::Csv,
        ExportFormat::Sarif,
        ExportFormat::Attestation,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            ExportFormat::Html => "HTML report",
            ExportFormat::Pdf => "PDF report",
            ExportFormat::Markdown => "Markdown",
            ExportFormat::Json => "JSON",
            ExportFormat::Csv => "CSV",
            ExportFormat::Sarif => "SARIF",
            ExportFormat::Attestation => "Attestation report",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            ExportFormat::Html => "html",
            ExportFormat::Pdf => "pdf",
            ExportFormat::Markdown | ExportFormat::Attestation => "md",
            ExportFormat::Json => "json",
            ExportFormat::Csv => "csv",
            ExportFormat::Sarif => "sarif",
        }
    }

    pub const fn code_language(self) -> &'static str {
        match self {
            ExportFormat::Html => "html",
            ExportFormat::Markdown | ExportFormat::Attestation => "markdown",
            ExportFormat::Json | ExportFormat::Sarif => "json",
            ExportFormat::Csv | ExportFormat::Pdf => "text",
        }
    }

    pub fn default_filename(self, timestamp_ms: i64) -> String {
        let secs = (timestamp_ms / 1000).max(0);
        let stem = match self {
            ExportFormat::Attestation => "penta-attestation",
            _ => "penta-findings",
        };
        format!("{stem}-{secs}.{}", self.extension())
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
    /// When the finding, its triage, evidence or a retest last changed.
    pub updated_ms: i64,
    pub lane: FindingLane,
    /// When it was closed: `None` while open, or when no close time is on record.
    pub closed_at_ms: Option<i64>,
}

impl IssueRow {
    /// Still to fix: not resolved and not refuted.
    pub fn is_open(&self) -> bool {
        finding_is_open(&self.finding.status, &self.triage_state, self.lane)
    }

    /// When an open finding is due under `policy`: created plus its severity's SLA days.
    pub fn due_ms(&self, policy: &SlaPolicy) -> Option<i64> {
        self.is_open().then(|| {
            self.finding.created_at_ms
                + i64::from(sla_days(policy, &self.finding.severity)) * DAY_MS
        })
    }

    pub fn is_overdue(&self, policy: &SlaPolicy, now_ms: i64) -> bool {
        self.due_ms(policy).is_some_and(|due| now_ms > due)
    }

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

pub const DAY_MS: i64 = 86_400_000;
const WEEK_MS: i64 = 7 * DAY_MS;

/// The SLA days `policy` gives a finding of `severity`.
pub fn sla_days(policy: &SlaPolicy, severity: &str) -> u32 {
    match severity_bucket(severity) {
        0 => policy.critical_days,
        1 => policy.high_days,
        2 => policy.medium_days,
        3 => policy.low_days,
        _ => policy.info_days,
    }
}

/// `policy` with the days of [`SEVERITIES`]`[bucket]` set to `days`.
pub fn with_sla_days(policy: SlaPolicy, bucket: usize, days: u32) -> SlaPolicy {
    let mut p = policy;
    match bucket {
        0 => p.critical_days = days,
        1 => p.high_days = days,
        2 => p.medium_days = days,
        3 => p.low_days = days,
        _ => p.info_days = days,
    }
    p
}

/// Mean time to remediate one severity: the mean of close minus open over its fixed findings
/// that have a close time on record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mttr {
    pub mean_ms: i64,
    pub fixed: usize,
}

/// [`Mttr`] per [`SEVERITIES`] bucket, `None` where nothing was fixed with a close time.
pub fn mttr_by_severity(rows: &[IssueRow]) -> [Option<Mttr>; 5] {
    let mut sums = [(0i64, 0usize); 5];
    for row in rows {
        let fixed = row.finding.status.trim().eq_ignore_ascii_case("fixed")
            || row.triage_state.trim().eq_ignore_ascii_case("fixed");
        if let (true, Some(closed)) = (fixed, row.closed_at_ms) {
            let slot = &mut sums[severity_bucket(&row.finding.severity)];
            slot.0 += (closed - row.finding.created_at_ms).max(0);
            slot.1 += 1;
        }
    }
    sums.map(|(sum, n)| {
        (n > 0).then(|| Mttr {
            mean_ms: sum / i64::try_from(n).unwrap_or(i64::MAX),
            fixed: n,
        })
    })
}

/// Findings opened and closed in one week (Monday 00:00 UTC onward).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeekCount {
    pub start_ms: i64,
    pub opened: usize,
    pub closed: usize,
}

/// The last `weeks` weeks up to the one holding `now_ms`, oldest first.
pub fn weekly_trend(rows: &[IssueRow], now_ms: i64, weeks: usize) -> Vec<WeekCount> {
    // 1970-01-01 was a Thursday: Monday-aligned weeks start 3 days before the epoch's week.
    let monday = |ms: i64| (ms + 3 * DAY_MS).div_euclid(WEEK_MS) * WEEK_MS - 3 * DAY_MS;
    let last = monday(now_ms);
    let span = i64::try_from(weeks).unwrap_or(0);
    let first = last - (span - 1) * WEEK_MS;
    let mut out: Vec<WeekCount> = (0..span)
        .map(|i| WeekCount {
            start_ms: first + i * WEEK_MS,
            opened: 0,
            closed: 0,
        })
        .collect();
    let slot = |ms: i64| -> Option<usize> {
        (ms >= first && ms < last + WEEK_MS)
            .then(|| usize::try_from((ms - first) / WEEK_MS).ok())
            .flatten()
    };
    for row in rows {
        if let Some(i) = slot(row.finding.created_at_ms) {
            out[i].opened += 1;
        }
        if let Some(i) = row.closed_at_ms.and_then(slot) {
            out[i].closed += 1;
        }
    }
    out
}

/// The OWASP Top 10 (2021) class of a finding's `vuln_class`: a `CWE-n` it names, else the CWE
/// of the Penta check whose id it is (active check slugs, API rule ids, passive rule ids).
pub fn owasp_class_of(vuln_class: &str) -> Option<OwaspTop10> {
    owasp_top10_for_vuln_class(vuln_class).or_else(|| {
        penta_proxy::issue_defs::find(vuln_class.trim())
            .and_then(|d| d.cwe)
            .and_then(owasp_top10_for_cwe)
    })
}

/// Open candidates grouped by OWASP Top 10 (2021) class in the Top 10's order, findings whose
/// class names no mapped CWE last; most severe first within a group.
pub fn exploitation_queue(rows: &[IssueRow]) -> Vec<(Option<OwaspTop10>, Vec<&IssueRow>)> {
    let mut groups: BTreeMap<(bool, Option<OwaspTop10>), Vec<&IssueRow>> = BTreeMap::new();
    for row in rows
        .iter()
        .filter(|r| r.lane == FindingLane::Candidate && r.is_open())
    {
        let class = owasp_class_of(&row.finding.vuln_class);
        groups
            .entry((class.is_none(), class))
            .or_default()
            .push(row);
    }
    groups
        .into_iter()
        .map(|((_, class), mut rows)| {
            rows.sort_by_key(|r| (severity_rank(&r.finding.severity), r.finding.created_at_ms));
            (class, rows)
        })
        .collect()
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
    let mut lifecycles: HashMap<String, (FindingLane, Option<i64>)> = store
        .list_finding_lifecycles()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|l| (l.finding_id, (l.lane, l.closed_at_ms)))
        .collect();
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
            let triage_updated = triage.as_ref().map(|t| t.updated_at_ms);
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
            let updated_ms = evidence
                .iter()
                .map(|e| e.created_at_ms)
                .chain(retests.iter().map(|r| r.timestamp_ms))
                .chain(triage_updated)
                .fold(finding.created_at_ms, i64::max);
            let (lane, closed_at_ms) = lifecycles.remove(&finding.id).unwrap_or_default();
            Ok(IssueRow {
                lane,
                closed_at_ms,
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
                updated_ms,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    rows.sort_by_key(|row| severity_rank(&row.finding.severity));
    Ok(rows)
}

/// The issue rows whose severity and triage state are shown and that hold the search text.
pub fn filter_issues<'a>(
    issues: &'a [IssueRow],
    severities: &[bool; 5],
    states: &[bool; 5],
    lanes: &[bool; 3],
    query: &str,
) -> Vec<&'a IssueRow> {
    let needle = query.trim().to_ascii_lowercase();
    issues
        .iter()
        .filter(|row| {
            severities[severity_bucket(&row.finding.severity)]
                && states[triage_bucket(&row.triage_state)]
                && lanes[lane_bucket(row.lane)]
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

/// [`SecretScanner`] as the redactor of structured finding fields.
struct ScannerRedactor(SecretScanner);

impl ExportRedactor for ScannerRedactor {
    fn redact(&self, input: &str) -> (String, usize) {
        self.0.redact_text_for_export(input)
    }
}

/// Render workspace findings in `format` and ALWAYS pass through `SecretScanner::redact_text_for_export`.
///
/// PDF and the attestation report are laid out from fields redacted one by one before
/// rendering: redacting a PDF afterwards would move the byte offsets its cross-reference table
/// records. `scope` is the workspace's in-scope hosts, which the attestation report lists.
pub fn render_redacted_export(
    store: &WorkspaceStore,
    workspace_name: &str,
    scope: &[String],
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
        ExportFormat::Pdf | ExportFormat::Attestation => {
            let retests = store
                .list_finding_retests(None)
                .map_err(|e| e.to_string())?;
            let enriched = enrich_findings_with_retests(&findings, &triages, &evidence, &retests);
            return render_laid_out(store, workspace_name, scope, format, &enriched);
        }
    };
    let (redacted, secrets_redacted) = SecretScanner::new().redact_text_for_export(&rendered);
    Ok(RedactedExport {
        format,
        content: redacted,
        secrets_redacted,
        findings_count: findings.len(),
    })
}

/// PDF or the attestation report of `enriched`, its fields redacted before layout.
fn render_laid_out(
    store: &WorkspaceStore,
    workspace_name: &str,
    scope: &[String],
    format: ExportFormat,
    enriched: &[penta_core::EnrichedFinding],
) -> Result<RedactedExport, String> {
    let lanes: HashMap<String, FindingLane> = store
        .list_finding_lifecycles()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|l| (l.finding_id, l.lane))
        .collect();
    let (redacted, secrets_redacted) =
        redact_enriched_findings(enriched, &ScannerRedactor(SecretScanner::new()));
    let content = if format == ExportFormat::Pdf {
        export_findings_pdf(workspace_name, &redacted, &lanes, now_ms())
    } else {
        let systems = store.tested_systems().map_err(|e| e.to_string())?;
        let coverage = store
            .list_coverage_entries()
            .map_err(|e| format!("list coverage entries: {e}"))?;
        let markdown = export_attestation_markdown(&AttestationInput {
            workspace_name,
            scope,
            systems: &systems,
            coverage: &coverage,
            findings: &redacted,
            lanes: &lanes,
            generated_at_ms: now_ms(),
        });
        // Hosts and coverage notes are not finding fields; the whole text is redacted too.
        SecretScanner::new().redact_text_for_export(&markdown).0
    };
    Ok(RedactedExport {
        format,
        content,
        secrets_redacted,
        findings_count: enriched.len(),
    })
}

const REPORT_EXTENSIONS: &[&str] = &["html", "md", "json", "csv", "sarif", "pdf"];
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
            "report file name '{file_name}' must be a plain name ending in .html, .md, .json, .csv, .sarif, or .pdf"
        ));
    }
    Ok(workspace_dir.join("reports").join(file_name))
}
