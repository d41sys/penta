//! Pure domain logic for the Findings pane: issue enrichment & joining, triage/severity/lane
//! filtering, PoC URL extraction, retest verdict classification, passive alert promotion,
//! coverage ledger validation, the exploitation queue and its lane moves, SLA due dates and MTTR, and redacted
//! multi-format report export.

use std::borrow::Borrow;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use url::Url;

use agent::{
    CANONICAL_COVERAGE_OUTCOMES, CoverageOutcome, OwaspTop10, compute_finding_fingerprint,
    owasp_top10_for_cwe, owasp_top10_for_vuln_class,
};
use domain::re::BinaryPlace;
use domain::{
    AttackCheck, BlobStore, ControlCheck, CoverageEntryRecord, ExportRedactor, FindingAttachment,
    FindingEvidenceRecord, FindingLane, FindingRecord, FindingRetestRecord, FindingTriageRecord,
    FindingVerdict, HeaderList, LinkedReport, MachineResult, PassiveAlertRecord, PdfReport,
    RetestVerdict, Screenshots, SlaPolicy, VerdictSource, WorkspaceStore,
    export_executive_report_html_linked, export_findings_csv, export_findings_json,
    export_findings_markdown_linked, export_findings_sarif, export_workspace_attestation,
    export_workspace_pdf, finding_is_open, recorded_origin, redact_enriched_findings,
};
use protect::SecretScanner;
use protect::screenshot::ScreenshotSanitizer;
use proxy::ReplayResponse;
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

    pub const fn key(self) -> &'static str {
        match self {
            FindingsTab::Issues => "findings.tab.issues",
            FindingsTab::Queue => "findings.tab.queue",
            FindingsTab::PassiveAlerts => "findings.tab.passive",
            FindingsTab::Coverage => "findings.tab.coverage",
            FindingsTab::Export => "ui.export",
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

    /// The name in the format list; a format that is only a proper name has it here, the others
    /// a catalog key.
    pub fn title(self, words: &weft::Strings) -> &str {
        match self {
            ExportFormat::Html => words.get("findings.export.html"),
            ExportFormat::Pdf => words.get("findings.export.pdf"),
            ExportFormat::Markdown => "Markdown",
            ExportFormat::Json => "JSON",
            ExportFormat::Csv => "CSV",
            ExportFormat::Sarif => "SARIF",
            ExportFormat::Attestation => words.get("findings.export.attestation"),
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
            ExportFormat::Csv | ExportFormat::Pdf => "Text",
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

/// What an export wrote. A PDF keeps the text drawn in it beside the file, for the preview and
/// the save gate; its glyph codes are not readable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReportContent {
    Text(String),
    Pdf(PdfReport),
    /// HTML or Markdown: its screenshots are put in when the file is written.
    Linked(LinkedReport),
}

impl std::ops::Deref for ReportContent {
    type Target = str;

    /// The file.
    fn deref(&self) -> &str {
        match self {
            ReportContent::Text(text) => text,
            ReportContent::Pdf(report) => report.pdf(),
            ReportContent::Linked(report) => report.text(),
        }
    }
}

impl From<String> for ReportContent {
    fn from(text: String) -> Self {
        ReportContent::Text(text)
    }
}

impl Default for ReportContent {
    fn default() -> Self {
        ReportContent::Text(String::new())
    }
}

impl ReportContent {
    /// What the preview shows and Copy takes: the file, or for a PDF its text to read.
    pub fn readable(&self) -> String {
        match self {
            ReportContent::Text(text) => text.clone(),
            ReportContent::Pdf(report) => report.text().to_string(),
            ReportContent::Linked(report) => report.text().to_string(),
        }
    }
}

/// Rendered & redacted export output.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RedactedExport {
    pub format: ExportFormat,
    pub content: ReportContent,
    pub secrets_redacted: usize,
    pub findings_count: usize,
}

/// One finding joined with its triage metadata, bound evidence, retests, primary proof location,
/// CVSS v4.0 score, and deterministic fingerprint.
#[derive(Clone, Debug, PartialEq)]
pub struct IssueRow {
    pub finding: FindingRecord,
    pub screenshots: Vec<FindingAttachment>,
    pub triage_state: String,
    pub poe_level: String,
    pub verification_note: String,
    pub fingerprint: String,
    pub host: Option<String>,
    pub path: Option<String>,
    pub evidence: Vec<FindingEvidenceRecord>,
    pub retests: Vec<FindingRetestRecord>,
    /// Computed from the finding's stored base metrics; `None` when it has none.
    pub cvss_score: Option<f64>,
    pub cvss_vector: Option<String>,
    /// When the finding, its triage, evidence or a retest last changed.
    pub updated_ms: i64,
    pub lane: FindingLane,
    /// When it was closed: `None` while open, or when no close time is on record.
    pub closed_at_ms: Option<i64>,
    /// When a retest last brought it back from closed.
    pub reopened_at_ms: Option<i64>,
    /// Who said what of it and when, oldest first.
    pub verdicts: Vec<FindingVerdict>,
    /// The newer result that disagrees with the person's verdict, while nobody has answered it.
    pub new_result: Option<FindingVerdict>,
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
            _ => match self.binary_place() {
                Some(place) => place.label(),
                None => self
                    .finding
                    .asset_id
                    .clone()
                    .unwrap_or_else(|| "workspace".to_string()),
            },
        }
    }

    /// The address in a binary the finding is at, when it is at one.
    pub fn binary_place(&self) -> Option<BinaryPlace> {
        self.finding
            .asset_id
            .as_deref()
            .and_then(BinaryPlace::parse)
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
pub fn mttr_by_severity<T: Borrow<IssueRow>>(rows: &[T]) -> [Option<Mttr>; 5] {
    let mut sums = [(0i64, 0usize); 5];
    for row in rows {
        let row: &IssueRow = row.borrow();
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
        proxy::issue_defs::find(vuln_class.trim())
            .and_then(|d| d.cwe)
            .and_then(owasp_top10_for_cwe)
    })
}

/// Whether the exploitation queue lists `row`: triage has not closed it as fixed, a false
/// positive or a duplicate. Its lane says where it stands on proof, so a finding proven or
/// shown not exploitable stays in the queue, where it can be reopened.
pub fn in_queue(row: &IssueRow) -> bool {
    finding_is_open(
        &row.finding.status,
        &row.triage_state,
        FindingLane::Candidate,
    )
}

/// The positions in `rows` of what the exploitation queue lists in `lane` (every lane for
/// `None`) and `class` (every class for `None`; see [`class_slot`]), most severe first, the
/// oldest first within a severity.
pub fn queue_rows<T: Borrow<IssueRow>>(
    rows: &[T],
    lane: Option<FindingLane>,
    class: Option<usize>,
) -> Vec<usize> {
    let mut out: Vec<usize> = (0..rows.len())
        .filter(|&i| {
            let r: &IssueRow = rows[i].borrow();
            in_queue(r)
                && lane.is_none_or(|l| r.lane == l)
                && class.is_none_or(|c| class_slot(&r.finding.vuln_class) == c)
        })
        .collect();
    out.sort_by(|&a, &b| {
        let (a, b): (&IssueRow, &IssueRow) = (rows[a].borrow(), rows[b].borrow());
        (
            severity_rank(&a.finding.severity),
            a.finding.created_at_ms,
            &a.finding.id,
        )
            .cmp(&(
                severity_rank(&b.finding.severity),
                b.finding.created_at_ms,
                &b.finding.id,
            ))
    });
    out
}

/// Where a finding's class sits among the OWASP Top 10 (the place in [`OwaspTop10::ALL`]), or
/// [`OTHER_CLASS`] for one outside it.
pub fn class_slot(vuln_class: &str) -> usize {
    owasp_class_of(vuln_class)
        .and_then(|c| OwaspTop10::ALL.iter().position(|&x| x == c))
        .unwrap_or(OTHER_CLASS)
}

/// The class slot of a finding outside the OWASP Top 10.
pub const OTHER_CLASS: usize = OwaspTop10::ALL.len();

/// What the queue's class filter offers: every class, each class of the Top 10, then the rest.
/// The first choice is every class; choice `n` is class slot `n - 1`.
pub fn class_choices() -> Vec<String> {
    std::iter::once("All classes".to_string())
        .chain(
            OwaspTop10::ALL
                .iter()
                .map(|c| format!("{} {}", &c.id()[..3], class_name(*c))),
        )
        .chain(std::iter::once("Not in the Top 10".to_string()))
        .collect()
}

/// A class's name short enough for a table cell and a filter.
pub const fn class_name(class: OwaspTop10) -> &'static str {
    match class {
        OwaspTop10::A01BrokenAccessControl => "Access control",
        OwaspTop10::A02CryptographicFailures => "Cryptography",
        OwaspTop10::A03Injection => "Injection",
        OwaspTop10::A04InsecureDesign => "Insecure design",
        OwaspTop10::A05SecurityMisconfiguration => "Misconfiguration",
        OwaspTop10::A06VulnerableComponents => "Old components",
        OwaspTop10::A07AuthenticationFailures => "Authentication",
        OwaspTop10::A08IntegrityFailures => "Integrity",
        OwaspTop10::A09LoggingFailures => "Logging",
        OwaspTop10::A10Ssrf => "SSRF",
    }
}

/// A finding's class as the queue's Class column shows it: `A03 Injection`, or `Other`.
pub fn class_cell(vuln_class: &str) -> String {
    match owasp_class_of(vuln_class) {
        Some(c) => format!("{} {}", &c.id()[..3], class_name(c)),
        None => "Other".to_string(),
    }
}

/// A change of a queue item's lane, as a button names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueMove {
    MarkExploited,
    MarkNotExploitable,
    Reopen,
}

impl QueueMove {
    pub const fn key(self) -> &'static str {
        match self {
            QueueMove::MarkExploited => "findings.queue.mark_exploited",
            QueueMove::MarkNotExploitable => "findings.queue.mark_refuted",
            QueueMove::Reopen => "findings.queue.reopen",
        }
    }

    /// The word a button's key ends with.
    pub const fn slug(self) -> &'static str {
        match self {
            QueueMove::MarkExploited => "exploited",
            QueueMove::MarkNotExploitable => "not-exploitable",
            QueueMove::Reopen => "reopen",
        }
    }

    /// The lane the item is in afterwards.
    pub const fn lane(self) -> FindingLane {
        match self {
            QueueMove::MarkExploited => FindingLane::Exploited,
            QueueMove::MarkNotExploitable => FindingLane::Refuted,
            QueueMove::Reopen => FindingLane::Candidate,
        }
    }
}

/// What may be done to an item in `lane`: a candidate is proven or ruled out; a proven or ruled
/// out item goes back to the candidates. Nothing moves a lane to itself.
pub const fn queue_moves(lane: FindingLane) -> &'static [QueueMove] {
    match lane {
        FindingLane::Candidate => &[QueueMove::MarkExploited, QueueMove::MarkNotExploitable],
        FindingLane::Exploited | FindingLane::Refuted => &[QueueMove::Reopen],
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
    let mut screenshots: HashMap<String, Vec<FindingAttachment>> = HashMap::new();
    for shot in store
        .list_finding_attachments(None)
        .map_err(|e| e.to_string())?
    {
        screenshots
            .entry(shot.finding_id.clone())
            .or_default()
            .push(shot);
    }
    let cvss_map: HashMap<String, domain::export::CvssV4Score> = store
        .list_finding_cvss4_vectors()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter_map(|r| {
            domain::export::validate_cvss4_vector(&r.vector)
                .ok()
                .map(|s| (r.finding_id, s))
        })
        .collect();
    let mut standings = store.verdict_standings().map_err(|e| e.to_string())?;
    let mut locations: BTreeMap<i64, Option<(String, String, String)>> = BTreeMap::new();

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
                            .map(|r| (r.method, r.host, r.path));
                        locations.insert(id, hit.clone());
                        hit
                    }
                },
                None => None,
            };
            let (method, host, path) = match location {
                Some((method, host, path)) => (Some(method), Some(host), Some(path)),
                None => (None, None, None),
            };
            let triage = triages.remove(&finding.id);
            let triage_updated = triage.as_ref().map(|t| t.updated_at_ms);
            let poc_req = finding
                .poc_script
                .as_deref()
                .and_then(extract_request_from_poc);
            let target = match (&poc_req, &method, &path) {
                (Some((method, url)), ..) => format!("{method} {url}"),
                (None, Some(method), Some(path)) => format!("{method} {path}"),
                _ => path.clone().unwrap_or_else(|| finding.title.clone()),
            };
            let computed_fp = compute_finding_fingerprint(
                &finding.vuln_class,
                finding.asset_id.as_deref().unwrap_or(""),
                &target,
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
            let cvss = cvss_map.get(&finding.id);
            let evidence = evidence_map.remove(&finding.id).unwrap_or_default();
            let retests = retest_map.remove(&finding.id).unwrap_or_default();
            let updated_ms = evidence
                .iter()
                .map(|e| e.created_at_ms)
                .chain(retests.iter().map(|r| r.timestamp_ms))
                .chain(triage_updated)
                .fold(finding.created_at_ms, i64::max);
            let (lane, closed_at_ms) = lifecycles.remove(&finding.id).unwrap_or_default();
            let (verdicts, new_result) = match standings.remove(&finding.id) {
                Some(standing) => (
                    store
                        .finding_verdicts(&finding.id)
                        .map_err(|e| e.to_string())?,
                    standing.disagrees,
                ),
                None => (Vec::new(), None),
            };
            Ok(IssueRow {
                verdicts,
                new_result,
                screenshots: screenshots.remove(&finding.id).unwrap_or_default(),
                lane,
                closed_at_ms,
                reopened_at_ms: store
                    .finding_reopened_at(&finding.id)
                    .map_err(|e| e.to_string())?,
                finding,
                triage_state,
                poe_level,
                verification_note,
                fingerprint,
                host,
                path,
                evidence,
                retests,
                cvss_score: cvss.map(|c| c.score),
                cvss_vector: cvss.map(|c| c.vector.clone()),
                updated_ms,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    rows.sort_by_key(|row| severity_rank(&row.finding.severity));
    Ok(rows)
}

/// The positions in `issues` of the rows whose severity, triage state and lane are shown and
/// that hold the search text.
pub fn filter_issues<T: Borrow<IssueRow>>(
    issues: &[T],
    severities: &[bool; 5],
    states: &[bool; 5],
    lanes: &[bool; 3],
    query: &str,
) -> Vec<usize> {
    let needle = query.trim().to_ascii_lowercase();
    (0..issues.len())
        .filter(|&i| {
            let row: &IssueRow = issues[i].borrow();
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

/// Whether `alert` holds the search text `needle` (lower case, trimmed; empty matches all).
pub fn alert_matches(alert: &PassiveAlertRecord, needle: &str) -> bool {
    needle.is_empty()
        || alert.title.to_ascii_lowercase().contains(needle)
        || alert.rule_id.to_ascii_lowercase().contains(needle)
        || alert.host.to_ascii_lowercase().contains(needle)
        || alert.path.to_ascii_lowercase().contains(needle)
        || alert.evidence.to_ascii_lowercase().contains(needle)
        || alert.severity.to_ascii_lowercase().contains(needle)
}

/// The search text as [`alert_matches`] takes it.
pub fn alert_needle(query: &str) -> String {
    query.trim().to_ascii_lowercase()
}

/// Filter passive alerts by search query.
pub fn filter_passive_alerts<'a>(
    alerts: &'a [PassiveAlertRecord],
    query: &str,
) -> Vec<&'a PassiveAlertRecord> {
    let needle = alert_needle(query);
    alerts
        .iter()
        .filter(|a| alert_matches(a, &needle))
        .collect()
}

/// Where a request goes: its scheme, host (lower case, punycode for a name outside ASCII) and
/// port (the scheme's own when the URL names none), as the HTTP client reads the URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    scheme: String,
    host: String,
    port: u16,
}

/// `url` as the HTTP client parses it: an `http(s)` URL with a host, or the words that refuse
/// it. Everything that decides where a request goes reads this value, never the text again.
pub fn parse_target(url: &str) -> Result<Url, String> {
    let parsed =
        Url::parse(url.trim()).map_err(|e| format!("'{url}' is not a valid address: {e}."))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(format!("'{url}' is not an http(s) address with a host."));
    }
    Ok(parsed)
}

fn origin_of_url(url: &Url) -> Option<Origin> {
    Some(Origin {
        scheme: url.scheme().to_string(),
        host: url.host_str()?.to_ascii_lowercase(),
        port: url.port_or_known_default()?,
    })
}

/// The origin of an `http(s)` URL; `None` for any other text.
pub fn origin_of(url: &str) -> Option<Origin> {
    origin_of_url(&parse_target(url).ok()?)
}

/// The only headers a retest sends to an address that is not the recorded exchange's.
const NEUTRAL_HEADERS: [&str; 4] = ["accept", "accept-language", "content-type", "user-agent"];

/// What a retest says when the recorded exchange has no host to compare the address with.
pub const RETEST_UNKNOWN_ORIGIN: &str = "Replayed with only Accept, Accept-Language, Content-Type and User-Agent and no body: the recorded exchange has no known origin to compare the PoC's address with.";

/// What a retest says when it did not replay the recorded request as it was.
pub const RETEST_WITHOUT_CREDENTIALS: &str = "Replayed with only Accept, Accept-Language, Content-Type and User-Agent and no body: the PoC's address is not the recorded exchange's.";

/// A retest as it goes out: the address (the serialised form of the URL that was compared),
/// the headers and body, and the words to say when it is not the recorded request.
#[derive(Debug)]
pub struct RetestRequest {
    pub url: String,
    pub headers: HeaderList,
    pub body: Vec<u8>,
    pub left_out: Option<&'static str>,
}

/// What a retest sends to `url`. At the `recorded` exchange's scheme, host and port it is the
/// recorded headers and body; anywhere else only the neutral headers and no body, so no
/// credential of any name goes there. A recorded origin that is not known counts as another
/// one. An address that does not parse is refused.
pub fn retest_request(
    recorded: Option<&Origin>,
    url: &str,
    headers: HeaderList,
    body: Vec<u8>,
) -> Result<RetestRequest, String> {
    let parsed = parse_target(url)?;
    let same = recorded.is_some_and(|r| origin_of_url(&parsed).as_ref() == Some(r));
    // The address is the one that was compared; the path and query are as recorded.
    let url = match url.trim().split_once("://") {
        Some((_, rest)) => {
            // A fragment is the browser's own and was never on the wire.
            let rest = rest.split('#').next().unwrap_or(rest);
            let target = rest.find(['/', '\\', '?']).map_or("/", |at| &rest[at..]);
            format!("{}{target}", parsed.origin().ascii_serialization())
        }
        None => parsed.to_string(),
    };
    if same {
        return Ok(RetestRequest {
            url,
            headers,
            body,
            left_out: None,
        });
    }
    let (kept, left_out) = (
        recorded.is_some(),
        recorded.is_none() && (!headers.is_empty() || !body.is_empty()),
    );
    let headers = headers
        .into_iter()
        .filter(|(k, _)| NEUTRAL_HEADERS.iter().any(|n| k.eq_ignore_ascii_case(n)))
        .collect();
    Ok(RetestRequest {
        url,
        headers,
        body: Vec::new(),
        left_out: if kept {
            Some(RETEST_WITHOUT_CREDENTIALS)
        } else if left_out {
            Some(RETEST_UNKNOWN_ORIGIN)
        } else {
            None
        },
    })
}

/// Bind the recorded exchange `traffic_id` to the finding `finding_id` as proof at `poe_level`.
/// An exchange that was never recorded, or a level off the scale, is an error.
pub fn bind_evidence_in_store(
    store: &WorkspaceStore,
    finding_id: String,
    traffic_id: i64,
    poe_level: String,
    note: String,
) -> Result<FindingEvidenceRecord, String> {
    if !POE_LEVELS.contains(&poe_level.as_str()) {
        return Err(format!("'{poe_level}' is not a PoE level."));
    }
    if store
        .get_traffic_by_id(traffic_id)
        .map_err(|e| e.to_string())?
        .is_none()
    {
        return Err(format!("Exchange #{traffic_id} is not in History."));
    }
    let mut rec = FindingEvidenceRecord {
        id: 0,
        finding_id,
        traffic_id,
        poe_level,
        note,
        created_at_ms: now_ms(),
    };
    rec.id = store
        .bind_finding_evidence(&rec)
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

/// `(method, url)` of the request a PoC makes, for showing; `None` when it has no address or
/// one a retest would refuse (see [`poc_request`]).
pub fn extract_request_from_poc(poc: &str) -> Option<(String, String)> {
    poc_request(poc).ok().flatten()
}

/// The options of curl whose next word is their value, not an address.
const CURL_VALUE_OPTIONS: [&str; 16] = [
    "-H",
    "--header",
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "-X",
    "--request",
    "-e",
    "--referer",
    "-b",
    "--cookie",
    "-u",
    "--user",
    "-A",
];

/// The words of a shell line, quotes taken off and nothing else unescaped; the `\` that
/// continues a line is no word.
fn shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut open = false;
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                open = true;
            }
            None if c.is_whitespace() => {
                if open || !word.is_empty() {
                    words.push(std::mem::take(&mut word));
                }
                open = false;
            }
            None => word.push(c),
        }
    }
    if open || !word.is_empty() {
        words.push(word);
    }
    words.retain(|w| w != "\\");
    words
}

fn is_http_address(word: &str) -> bool {
    let head = word.get(..8).unwrap_or(word).to_ascii_lowercase();
    head.starts_with("https://") || head.starts_with("http://")
}

/// The address of a PoC. In a curl line it is curl's own address argument; in any other text
/// the first `http(s)://` word. An address with a backslash is refused with a message, not cut:
/// the shell and the HTTP client read a backslash differently, so what would be sent is unclear.
pub fn poc_request(poc: &str) -> Result<Option<(String, String)>, String> {
    let words = shell_words(poc);
    let url = match words
        .iter()
        .position(|w| w == "curl" || w.ends_with("/curl"))
    {
        Some(at) => {
            let mut rest = words[at + 1..].iter();
            let mut found = None;
            while let Some(word) = rest.next() {
                if word == "--url" {
                    found = rest.next().cloned();
                    break;
                }
                if CURL_VALUE_OPTIONS.contains(&word.as_str()) {
                    rest.next();
                } else if is_http_address(word) {
                    // A `;` or `)` after the word ends the command, not the address.
                    found = Some(word.trim_end_matches([';', ')', '`']).to_string());
                    break;
                }
            }
            found
        }
        None => {
            let Some(start) = poc.find("https://").or_else(|| poc.find("http://")) else {
                return Ok(None);
            };
            let rest = &poc[start..];
            let end = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '\'' | '"' | ')' | '`' | ';'))
                .unwrap_or(rest.len());
            Some(rest[..end].to_string())
        }
    };
    let Some(url) = url.filter(|u| !u.trim().is_empty()) else {
        return Ok(None);
    };
    if url.contains('\\') {
        return Err(format!(
            "The PoC's address '{url}' has a backslash, which a shell and an HTTP client read differently: write it without one."
        ));
    }
    let method = extract_curl_method(poc).unwrap_or_else(|| {
        if poc.contains(" -d ") || poc.contains(" --data ") || poc.contains(" --data-raw ") {
            "POST".to_string()
        } else {
            "GET".to_string()
        }
    });
    Ok(Some((method, url)))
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

/// The verdict of a retest of a finding with no control request: it can say the server did
/// not answer, and otherwise nothing.
pub fn judge_unchecked(
    status_code: u16,
    body_len: usize,
    duration_ms: u64,
) -> (RetestVerdict, String) {
    let attack = if status_code == 429 || status_code >= 500 {
        AttackCheck::ExecutionFailed
    } else {
        AttackCheck::Ambiguous
    };
    let verdict = RetestVerdict::judge(ControlCheck::NotConfigured, Some(attack));
    let summary = format!(
        "HTTP {status_code}, {body_len} bytes in {duration_ms} ms. This finding has no control \
         request, so a status cannot show whether it is fixed."
    );
    let summary = match verdict.next_step() {
        Some(step) => format!("{summary} {step}"),
        None => summary,
    };
    (verdict, summary)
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
    SecretScanner::new().redact_safe(&rendered).0.into_bytes()
}

/// Promote a passive alert to a Finding + Triage + Evidence binding (deduplicating by fingerprint),
/// mirroring `promote_passive_alert_in_store` in the Tauri host.
pub fn promote_passive_alert_in_store(
    store: &WorkspaceStore,
    alert_id: i64,
) -> Result<(FindingRecord, bool), String> {
    let alerts = store.all_passive_alerts().map_err(|e| e.to_string())?;
    let alert = alerts
        .into_iter()
        .find(|a| a.id == alert_id)
        .ok_or_else(|| format!("passive alert #{alert_id} not found"))?;
    let exchange = match alert.traffic_id {
        Some(id) => store.get_traffic_by_id(id).map_err(|e| e.to_string())?,
        None => None,
    };
    let scheme = exchange.as_ref().map(|r| r.scheme).unwrap_or_default();
    let target = exchange.map_or_else(
        || alert.path.clone(),
        |exchange| format!("{} {}", exchange.method, alert.path),
    );
    let origin = recorded_origin(scheme, &alert.host);
    let fp = compute_finding_fingerprint(&alert.rule_id, &origin, &target);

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
            .note_machine_result(
                &existing_finding.id,
                MachineResult::Found,
                VerdictSource::Scan,
                &alert.title,
                now_ms(),
            )
            .map_err(|e| e.to_string())?;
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
    store
        .upsert_finding(&rec, VerdictSource::Scan)
        .map_err(|e| e.to_string())?;
    store
        .upsert_finding_triage(
            &FindingTriageRecord {
                finding_id: fid.clone(),
                fingerprint: fp,
                poe_level: "L1".to_string(),
                triage_status: "pending".to_string(),
                verification_note: "Promoted from live Passive Security Scanner.".to_string(),
                updated_at_ms: ts,
            },
            VerdictSource::Scan,
        )
        .map_err(|e| e.to_string())?;
    if let Some(tid) = alert.traffic_id {
        store
            .bind_finding_evidence(&FindingEvidenceRecord {
                id: 0,
                finding_id: fid.clone(),
                traffic_id: tid,
                poe_level: "L1".to_string(),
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

/// Validate a coverage ledger entry using `agent::CoverageOutcome::parse`.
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
    if reason.trim().is_empty() {
        return Err("Say in the note how it was tested.".to_string());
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

/// [`SecretScanner`] as the redactor of structured finding fields.
pub(super) struct ScannerRedactor(pub(super) SecretScanner);

impl ExportRedactor for ScannerRedactor {
    fn redact(&self, input: &str) -> (String, usize) {
        self.0.redact_safe(input)
    }
}

/// Render workspace findings in `format`, their fields masked by `SecretScanner::redact_safe`
/// before rendering: a format that escapes, wraps or lays out its text hides it afterwards.
///
/// Markdown, JSON, CSV and SARIF are also masked as finished text, which keeps their structure;
/// so is the attestation report. HTML and PDF are not: the first would lose markup, and masking
/// a PDF would move the byte offsets its cross-reference table records. `scope` is the
/// workspace's in-scope hosts, which the attestation report lists.
pub fn render_redacted_export(
    store: &WorkspaceStore,
    blobs: &BlobStore,
    workspace_name: &str,
    scope: &[String],
    format: ExportFormat,
) -> Result<RedactedExport, String> {
    let mut enriched = store.enriched_findings().map_err(|e| e.to_string())?;
    let screenshots = Screenshots {
        blobs,
        sanitizer: &ScreenshotSanitizer,
    };
    if matches!(format, ExportFormat::Html | ExportFormat::Markdown) {
        screenshots
            .add_to(store, &mut enriched)
            .map_err(|e| e.to_string())?;
    }
    let redactor = ScannerRedactor(SecretScanner::new());
    let (masked, mut secrets_redacted) = redact_enriched_findings(&enriched, &redactor);
    let content = match format {
        ExportFormat::Html => {
            // Of these two the report shows counts only.
            let coverage = store
                .list_coverage_entries()
                .map_err(|e| format!("list coverage entries: {e}"))?;
            let passive = store
                .all_passive_alerts()
                .map_err(|e| format!("list passive alerts: {e}"))?;
            let (name, in_name) = redactor.redact(workspace_name);
            secrets_redacted += in_name;
            let ledger = store.ledger(None).map_err(|e| e.to_string())?;
            ReportContent::Linked(
                export_executive_report_html_linked(&name, &masked, &coverage, &passive)
                    .with_untried(&ledger, |text| redactor.redact(text).0),
            )
        }
        ExportFormat::Markdown => {
            let ledger = store.ledger(None).map_err(|e| e.to_string())?;
            let report =
                export_findings_markdown_linked(&masked).with_untried(&ledger, str::to_string);
            ReportContent::Linked(report.map_text(|text| {
                let (content, found) = redactor.redact(text);
                secrets_redacted += found;
                content
            }))
        }
        ExportFormat::Json | ExportFormat::Csv | ExportFormat::Sarif => {
            let rendered = match format {
                ExportFormat::Json => export_findings_json(&masked),
                ExportFormat::Csv => export_findings_csv(&masked),
                _ => export_findings_sarif(&masked),
            };
            let (content, found) = if format == ExportFormat::Csv {
                redactor.0.redact_safe_csv(&rendered)
            } else {
                redactor.redact(&rendered)
            };
            secrets_redacted += found;
            ReportContent::Text(content)
        }
        ExportFormat::Pdf | ExportFormat::Attestation => {
            return render_laid_out(store, screenshots, workspace_name, scope, format);
        }
    };
    Ok(RedactedExport {
        format,
        content,
        secrets_redacted,
        findings_count: enriched.len(),
    })
}

/// PDF or the attestation report, their fields masked before layout (`domain` makes both, here
/// and for the CLI).
fn render_laid_out(
    store: &WorkspaceStore,
    screenshots: Screenshots<'_>,
    workspace_name: &str,
    scope: &[String],
    format: ExportFormat,
) -> Result<RedactedExport, String> {
    let redactor = ScannerRedactor(SecretScanner::new());
    let (content, secrets_redacted, findings_count) = if format == ExportFormat::Pdf {
        let report = export_workspace_pdf(store, workspace_name, &redactor, now_ms(), screenshots)
            .map_err(|e| e.to_string())?;
        let content = ReportContent::Pdf(report.content);
        (content, report.secrets_redacted, report.findings_count)
    } else {
        let report =
            export_workspace_attestation(store, workspace_name, scope, &redactor, now_ms())
                .map_err(|e| e.to_string())?;
        let content = ReportContent::Text(report.content);
        (content, report.secrets_redacted, report.findings_count)
    };
    Ok(RedactedExport {
        format,
        content,
        secrets_redacted,
        findings_count,
    })
}

const REPORT_EXTENSIONS: &[&str] = &["html", "md", "json", "csv", "sarif", "pdf", "yml"];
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
            "report file name '{file_name}' must be a plain name ending in .{}",
            REPORT_EXTENSIONS.join(", .")
        ));
    }
    Ok(workspace_dir.join("reports").join(file_name))
}
