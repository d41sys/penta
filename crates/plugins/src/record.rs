//! Recording a finding a machine reports: the agent's `record_finding` and a run script's
//! `penta.finding`. The evidence is checked against the workspace, what is stored is masked, a
//! finding is a candidate, and one a person judged is not rewritten.

use std::time::{SystemTime, UNIX_EPOCH};

use domain::{
    BlobStore, ConfinedRepo, FindingEvidenceRecord, FindingRecord, MachineResult, TrafficRecord,
    VerdictSource, WorkspaceStore, compute_binary_fingerprint, compute_finding_fingerprint,
    compute_source_fingerprint, recorded_origin,
};
use proxy::active::parameter_fingerprint;
use proxy::model_view::ModelView;

use crate::mcp::CitedAddress;

pub(crate) const MAX_TITLE_CHARS: usize = 200;
pub(crate) const MAX_PARAMETER_CHARS: usize = 200;
pub(crate) const MAX_SUMMARY_CHARS: usize = 4_000;
pub(crate) const MAX_EVIDENCE_ITEMS: usize = 20;
/// Largest source file read to check a cited line.
pub(crate) const MAX_SOURCE_FILE_BYTES: u64 = 1024 * 1024;

pub(crate) enum Evidence {
    Traffic(i64),
    Source { file: String, line: usize },
    Binary(CitedAddress),
}

/// Who reports.
#[derive(Clone, Copy)]
pub(crate) enum Reporter<'a> {
    /// The agent, which also says what would show the finding false.
    Agent { counterevidence: &'a str },
    /// A script a person runs.
    Script,
}

/// A finding as it is reported.
pub(crate) struct Report<'a> {
    pub title: &'a str,
    pub cwe: &'a str,
    pub severity: &'a str,
    pub summary: &'a str,
    pub parameter: Option<&'a str>,
    pub evidence: &'a [Evidence],
    pub by: Reporter<'a>,
}

/// Where a report is kept, and what reads it.
pub(crate) struct Ledger<'a> {
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    pub repo: Option<&'a ConfinedRepo>,
    pub view: &'a ModelView,
}

/// What became of a report.
pub(crate) struct Recorded {
    pub finding_id: String,
    /// The finding's title and severity as stored, which are an earlier report's when this one
    /// joined it.
    pub title: String,
    pub severity: String,
    pub status: String,
    /// The first exchange cited.
    pub traffic_id: Option<i64>,
    pub deduplicated: bool,
    /// What a person decided about the finding this report joined.
    pub person_verdict: Option<String>,
    /// Where the finding this report joined is.
    pub place: Option<String>,
}

/// Where a finding is: its asset, its fingerprint and the words for it.
struct Place {
    asset: String,
    fingerprint: String,
    text: String,
}

impl Ledger<'_> {
    fn masked(&self, text: &str) -> String {
        self.view.text(self.store, self.blobs, text)
    }

    /// Where an exchange went, without the values of its query.
    fn exchange_place(&self, record: &TrafficRecord) -> String {
        let path = record.path.split('?').next().unwrap_or(&record.path);
        self.masked(&format!("{}{path}", record.host))
    }

    /// Record `report` as a candidate, or attach its evidence to the finding already at its
    /// place.
    ///
    /// # Errors
    /// A field is out of bounds, cited evidence does not exist, or the store refused.
    pub(crate) fn report(&self, report: &Report<'_>) -> Result<Recorded, String> {
        let title = report.title.trim();
        if title.is_empty() || title.chars().count() > MAX_TITLE_CHARS {
            return Err(format!("'title' must be 1 to {MAX_TITLE_CHARS} characters"));
        }
        let cwe = report.cwe.trim().to_ascii_uppercase();
        let digits = cwe.strip_prefix("CWE-").unwrap_or("");
        if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("'cwe' must look like CWE-79".to_string());
        }
        let severity = report.severity.trim().to_ascii_lowercase();
        if !["info", "low", "medium", "high", "critical"].contains(&severity.as_str()) {
            return Err("'severity' must be info, low, medium, high or critical".to_string());
        }
        let summary = report.summary.trim();
        if summary.is_empty() || summary.chars().count() > MAX_SUMMARY_CHARS {
            return Err(format!(
                "'summary' must be 1 to {MAX_SUMMARY_CHARS} characters"
            ));
        }
        let parameter = report.parameter.map(str::trim);
        if parameter
            .is_some_and(|name| name.is_empty() || name.chars().count() > MAX_PARAMETER_CHARS)
        {
            return Err(format!(
                "'parameter' must be a name of 1 to {MAX_PARAMETER_CHARS} characters"
            ));
        }
        check_evidence_count(report.evidence.len())?;
        // The evidence is checked against the workspace, never trusted as given.
        let mut lines = Vec::new();
        let mut traffic_ids = Vec::new();
        let mut place: Option<Place> = None;
        for item in report.evidence {
            match item {
                Evidence::Traffic(id) => {
                    let record = self
                        .store
                        .get_traffic_by_id(*id)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| format!("evidence: no History item with id {id}"))?;
                    place.get_or_insert_with(|| {
                        let origin = recorded_origin(record.scheme, &record.host);
                        let target = format!("{} {}", record.method, record.path);
                        Place {
                            asset: format!("host:{}", record.host),
                            fingerprint: match parameter {
                                Some(name) => parameter_fingerprint(&cwe, &origin, &target, name),
                                None => compute_finding_fingerprint(&cwe, &origin, &target),
                            },
                            text: self.exchange_place(&record),
                        }
                    });
                    traffic_ids.push(*id);
                    lines.push(format!("- traffic #{id}"));
                }
                Evidence::Source { file, line } => {
                    let text = self
                        .repo
                        .ok_or("this workspace has no source folder set")?
                        .read_file_to_string_with_limit(file, MAX_SOURCE_FILE_BYTES)
                        .map_err(|e| format!("evidence {file}:{line}: {e}"))?;
                    if *line > text.lines().count() {
                        return Err(format!(
                            "evidence {file}:{line}: the file has {} lines",
                            text.lines().count()
                        ));
                    }
                    place.get_or_insert_with(|| Place {
                        asset: format!("file:{file}"),
                        fingerprint: compute_source_fingerprint(&cwe, file, *line),
                        text: format!("{file}:{line}"),
                    });
                    lines.push(format!("- {file}:{line}"));
                }
                Evidence::Binary(cited) => {
                    let at = cited.place();
                    place.get_or_insert_with(|| Place {
                        asset: at.to_string(),
                        fingerprint: compute_binary_fingerprint(&cwe, &at.blake3, at.address),
                        text: at.label(),
                    });
                    lines.push(format!(
                        "- {} (BLAKE3 {}): `{}`",
                        at.label(),
                        at.blake3,
                        cited.quote().replace('`', "'")
                    ));
                }
            }
        }
        let place = place.ok_or("'evidence' must cite at least one item")?;
        let (prefix, source, said_by) = match report.by {
            Reporter::Agent { .. } => ("mcp", VerdictSource::Agent, "an agent"),
            // The nearest a verdict history has for an automated check a person runs.
            Reporter::Script => ("script", VerdictSource::Scan, "a script"),
        };
        let mut key = blake3::Hasher::new();
        key.update(place.fingerprint.as_bytes());
        key.update(title.as_bytes());
        for line in &lines {
            key.update(line.as_bytes());
        }
        let id = format!("{prefix}-{}", &key.finalize().to_hex()[..16]);
        let mut body = format!("{summary}\n\nEvidence:\n{}", lines.join("\n"));
        if let Reporter::Agent { counterevidence } = report.by {
            body.push_str("\n\nCounterevidence: ");
            body.push_str(counterevidence);
        }
        let record = FindingRecord {
            id,
            title: self.masked(title),
            severity,
            vuln_class: cwe,
            status: "candidate".to_string(),
            asset_id: Some(place.asset),
            traffic_id: traffic_ids.first().copied(),
            summary: self.masked(&body),
            poc_script: None,
            created_at_ms: now_ms(),
        };
        // A finding this report matches is not rewritten: the caller's text and severity must
        // not replace a triaged or verified finding's. The new evidence is attached to it
        // instead. Only one that nobody but the proof gate dismissed is reopened as this report.
        let (finding_id, deduplicated) = self
            .store
            .report_finding(&record, &place.fingerprint, source)
            .map_err(|e| e.to_string())?;
        if !traffic_ids.is_empty() {
            let short: String = self.masked(summary).chars().take(400).collect();
            let mut note = format!("reported by {said_by}: {short}");
            if let Reporter::Agent { counterevidence } = report.by {
                note.push_str(" | counterevidence: ");
                note.push_str(counterevidence);
            }
            let note = self.masked(&note);
            for traffic_id in &traffic_ids {
                self.store
                    .bind_finding_evidence_once(&FindingEvidenceRecord {
                        id: 0,
                        finding_id: finding_id.clone(),
                        traffic_id: *traffic_id,
                        poe_level: "L1".to_string(),
                        note: note.clone(),
                        created_at_ms: now_ms(),
                    })
                    .map_err(|e| e.to_string())?;
            }
        }
        let stored = self
            .store
            .get_finding(&finding_id)
            .map_err(|e| e.to_string())?
            .unwrap_or(record);
        let mut recorded = Recorded {
            title: self.masked(&stored.title),
            severity: stored.severity.clone(),
            status: stored.status.clone(),
            traffic_id: traffic_ids.first().copied(),
            finding_id,
            deduplicated,
            person_verdict: None,
            place: None,
        };
        if deduplicated {
            // A person's verdict stays, and the reporter is told so.
            let effect = self
                .store
                .note_machine_result(
                    &recorded.finding_id,
                    MachineResult::Found,
                    source,
                    &stored.title,
                    now_ms(),
                )
                .map_err(|e| e.to_string())?;
            recorded.person_verdict = self
                .store
                .judged_reply(&recorded.finding_id, effect)
                .map_err(|e| e.to_string())?;
            // The caller sees which finding took its report, so it can tell a wrong match.
            let exchange = match stored.traffic_id {
                Some(id) => self
                    .store
                    .get_traffic_by_id(id)
                    .map_err(|e| e.to_string())?,
                None => None,
            };
            recorded.place = Some(
                exchange
                    .as_ref()
                    .map_or(place.text, |record| self.exchange_place(record)),
            );
        }
        Ok(recorded)
    }
}

/// # Errors
/// None or too many.
pub(crate) fn check_evidence_count(count: usize) -> Result<(), String> {
    if count == 0 {
        return Err("at least one evidence item is required".to_string());
    }
    if count > MAX_EVIDENCE_ITEMS {
        return Err(format!("at most {MAX_EVIDENCE_ITEMS} evidence items"));
    }
    Ok(())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_millis()).unwrap_or(0))
        .unwrap_or(0)
}
