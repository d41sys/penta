//! The write side shared by the scanner parsers that postdate the original ingest set: assets,
//! deduplicated findings and coverage entries go through one tally, so every parser reports its
//! counts the same way and a store failure aborts the ingest instead of vanishing.

use std::collections::HashSet;

use domain::{AssetNode, CoverageEntryRecord, FindingRecord, WorkspaceStore};
use sha2::{Digest, Sha256};

use crate::autonomous::CoverageOutcome;
use crate::ingest::{MAX_INGEST_RECORDS, ScanIngestionReport};

/// One finding a parser wants stored.
pub(crate) struct NewFinding {
    /// Short tool name; prefixes the finding id and seeds the fingerprint.
    pub tool: &'static str,
    /// The tool's own check or advisory id; stored as the finding's rule (`vuln_class`).
    pub rule_id: String,
    pub title: String,
    pub severity: &'static str,
    pub asset_id: Option<String>,
    /// What tells two findings of the same rule apart: resource, file, line, package.
    pub location: Vec<String>,
    pub summary: String,
}

pub(crate) struct Tally<'a> {
    store: &'a WorkspaceStore,
    ts: i64,
    format: &'static str,
    seen_assets: HashSet<String>,
    assets_added: usize,
    findings_added: usize,
    findings_deduplicated: usize,
    coverage_added: usize,
    records: usize,
    truncated: bool,
}

impl<'a> Tally<'a> {
    pub(crate) fn new(store: &'a WorkspaceStore, ts: i64, format: &'static str) -> Self {
        Self {
            store,
            ts,
            format,
            seen_assets: HashSet::new(),
            assets_added: 0,
            findings_added: 0,
            findings_deduplicated: 0,
            coverage_added: 0,
            records: 0,
            truncated: false,
        }
    }

    /// Count one record against [`MAX_INGEST_RECORDS`]; `false` once the cap is reached, and
    /// the run is then reported as truncated.
    pub(crate) fn take_record(&mut self) -> bool {
        if self.records >= MAX_INGEST_RECORDS {
            self.truncated = true;
            return false;
        }
        self.records += 1;
        true
    }

    pub(crate) fn asset(&mut self, node: &AssetNode) -> Result<(), String> {
        self.store
            .upsert_asset(node, self.ts)
            .map_err(|e| format!("asset {}: {e}", node.id))?;
        if self.seen_assets.insert(node.id.clone()) {
            self.assets_added += 1;
        }
        Ok(())
    }

    pub(crate) fn edge(&self, source: &str, target: &str, relation: &str) -> Result<(), String> {
        self.store
            .add_asset_edge(source, target, relation)
            .map_err(|e| format!("edge {source} -> {target}: {e}"))
    }

    pub(crate) fn finding(&mut self, f: &NewFinding) -> Result<(), String> {
        let mut hasher = Sha256::new();
        for part in std::iter::once(f.tool)
            .chain(std::iter::once(f.rule_id.as_str()))
            .chain(f.location.iter().map(String::as_str))
        {
            hasher.update(part.as_bytes());
            hasher.update([0]);
        }
        let fingerprint = hex::encode(hasher.finalize());
        let record = FindingRecord {
            id: format!(
                "{}-{}",
                f.tool,
                fingerprint.get(..16).unwrap_or(&fingerprint)
            ),
            title: f.title.clone(),
            severity: f.severity.to_string(),
            vuln_class: f.rule_id.clone(),
            status: "candidate".to_string(),
            asset_id: f.asset_id.clone(),
            traffic_id: None,
            summary: f.summary.clone(),
            poc_script: None,
            created_at_ms: self.ts,
        };
        let (_, deduplicated) = self
            .store
            .upsert_finding_dedup_with_fingerprint(&record, &fingerprint)
            .map_err(|e| format!("finding {}: {e}", f.rule_id))?;
        if deduplicated {
            self.findings_deduplicated += 1;
        } else {
            self.findings_added += 1;
        }
        Ok(())
    }

    /// One coverage entry per scanned surface: what was checked and what it reported.
    pub(crate) fn coverage(
        &mut self,
        tool: &str,
        surface: &str,
        risk_area: &str,
        failed: usize,
        passed: usize,
    ) -> Result<(), String> {
        let outcome = if failed > 0 {
            CoverageOutcome::Reported
        } else {
            CoverageOutcome::NoIssueFound
        };
        self.store
            .upsert_coverage_entry(&CoverageEntryRecord {
                id: format!("cov-{tool}-{}", short_hash(surface)),
                surface: surface.to_string(),
                risk_area: risk_area.to_string(),
                outcome: outcome.as_str().to_string(),
                evidence: format!("{tool}: {failed} failed, {passed} passed checks on {surface}"),
                reason: String::new(),
                updated_at_ms: self.ts,
            })
            .map_err(|e| format!("coverage {surface}: {e}"))?;
        self.coverage_added += 1;
        Ok(())
    }

    pub(crate) fn finish(mut self, tool: &str) -> Result<ScanIngestionReport, String> {
        if self.truncated {
            self.store
                .upsert_coverage_entry(&CoverageEntryRecord {
                    id: format!("cov-{tool}-truncated"),
                    surface: tool.to_string(),
                    risk_area: "Ingestion limits".to_string(),
                    outcome: CoverageOutcome::NeedsFollowup.as_str().to_string(),
                    evidence: format!("{tool} report holds more than {MAX_INGEST_RECORDS} records"),
                    reason: format!(
                        "Only the first {MAX_INGEST_RECORDS} records were ingested; split the report and ingest the rest."
                    ),
                    updated_at_ms: self.ts,
                })
                .map_err(|e| format!("coverage {tool}: {e}"))?;
            self.coverage_added += 1;
        }
        Ok(ScanIngestionReport {
            format: self.format.to_string(),
            assets_added: self.assets_added,
            findings_added: self.findings_added,
            findings_deduplicated: self.findings_deduplicated,
            coverage_added: self.coverage_added,
        })
    }
}

fn short_hash(input: &str) -> String {
    let encoded = hex::encode(Sha256::digest(input.as_bytes()));
    encoded.get(..16).unwrap_or(&encoded).to_string()
}
