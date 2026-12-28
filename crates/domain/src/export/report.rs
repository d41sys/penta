//! The findings report as PDF and the attestation report, made from a workspace's store. The
//! desktop and the CLI both export through here.

use super::{
    AttestationInput, EnrichedFinding, ExportRedactor, PdfError, PdfReport, VerdictAuthor,
    enrich_findings_with_retests, export_attestation_markdown, export_findings_pdf,
    redact_enriched_findings,
};
use crate::blobs::BlobStore;
use crate::screenshot::ImageSanitizer;
use crate::store::{AttachmentError, StoreError, VerdictSource, WorkspaceStore};

impl WorkspaceStore {
    /// Every finding with all a report says of it: triage, evidence, retests, CVSS score, lane,
    /// who gave its verdict and whether a newer result disagrees. Every report starts here;
    /// screenshots are added with [`Screenshots::add_to`].
    ///
    /// # Errors
    /// When a read fails.
    pub fn enriched_findings(&self) -> Result<Vec<EnrichedFinding>, StoreError> {
        let rows = self.report_rows()?;
        let mut out = enrich_findings_with_retests(
            &rows.findings,
            &rows.triages,
            &rows.evidence,
            &rows.retests,
            &rows.cvss4,
        );
        let mut standings = rows.standings;
        let lanes: std::collections::HashMap<_, _> = rows
            .lifecycles
            .into_iter()
            .map(|l| (l.finding_id, l.lane))
            .collect();
        let not_applied = rows.not_applied;
        for item in &mut out {
            let verdict = &mut item.verdict;
            verdict.lane = lanes.get(&item.finding.id).copied().unwrap_or_default();
            if let Some(standing) = standings.remove(&item.finding.id) {
                if standing.given_by == VerdictSource::Person {
                    verdict.by = VerdictAuthor::Person;
                }
                verdict.judged = standing.judged;
                verdict.new_result_disagrees = standing.disagrees.is_some();
            }
            verdict.not_applied = item
                .retests
                .iter()
                .map(|r| r.id)
                .filter(|id| not_applied.contains(id))
                .collect();
        }
        Ok(out)
    }
}

/// Why a report could not be made.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Pdf(#[from] PdfError),
    /// Names the screenshot that stopped the export.
    #[error(transparent)]
    Attachment(#[from] AttachmentError),
}

/// What reports read screenshots with.
#[derive(Clone, Copy)]
pub struct Screenshots<'a> {
    pub blobs: &'a BlobStore,
    pub sanitizer: &'a dyn ImageSanitizer,
}

impl std::fmt::Debug for Screenshots<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Screenshots").finish_non_exhaustive()
    }
}

impl Screenshots<'_> {
    /// Give each finding its screenshots, sanitized. One that cannot be is an error: a report
    /// is never written without it, or with the file as attached.
    pub fn add_to(
        &self,
        store: &WorkspaceStore,
        findings: &mut [EnrichedFinding],
    ) -> Result<(), ReportError> {
        for attachment in store.list_finding_attachments(None)? {
            if let Some(item) = findings
                .iter_mut()
                .find(|f| f.finding.id == attachment.finding_id)
            {
                item.screenshots
                    .push(attachment.sanitized(self.blobs, self.sanitizer)?);
            }
        }
        Ok(())
    }
}

/// A report, with how much was masked in it and how many findings it was made from.
#[derive(Debug)]
pub struct Exported<T> {
    pub content: T,
    pub secrets_redacted: usize,
    pub findings_count: usize,
}

/// What both reports are laid out from, every finding field and the workspace name masked.
struct Fields {
    workspace_name: String,
    findings: Vec<EnrichedFinding>,
    secrets_redacted: usize,
}

fn fields<R: ExportRedactor + ?Sized>(
    store: &WorkspaceStore,
    workspace_name: &str,
    redactor: &R,
    screenshots: Option<Screenshots<'_>>,
) -> Result<Fields, ReportError> {
    let mut enriched = store.enriched_findings()?;
    if let Some(screenshots) = screenshots {
        screenshots.add_to(store, &mut enriched)?;
    }
    let (findings, in_fields) = redact_enriched_findings(&enriched, redactor);
    let (workspace_name, in_name) = redactor.redact(workspace_name);
    Ok(Fields {
        workspace_name,
        findings,
        secrets_redacted: in_fields + in_name,
    })
}

/// The findings report of `store` as PDF, masked by `redactor` before it is laid out.
pub fn export_workspace_pdf<R: ExportRedactor + ?Sized>(
    store: &WorkspaceStore,
    workspace_name: &str,
    redactor: &R,
    generated_at_ms: i64,
    screenshots: Screenshots<'_>,
) -> Result<Exported<PdfReport>, ReportError> {
    let f = fields(store, workspace_name, redactor, Some(screenshots))?;
    let content = export_findings_pdf(&f.workspace_name, &f.findings, generated_at_ms, redactor)?;
    Ok(Exported {
        content,
        secrets_redacted: f.secrets_redacted,
        findings_count: f.findings.len(),
    })
}

/// The attestation report of `store` as Markdown, listing the in-scope hosts `scope`.
pub fn export_workspace_attestation<R: ExportRedactor + ?Sized>(
    store: &WorkspaceStore,
    workspace_name: &str,
    scope: &[String],
    redactor: &R,
    generated_at_ms: i64,
) -> Result<Exported<String>, ReportError> {
    let f = fields(store, workspace_name, redactor, None)?;
    let markdown = export_attestation_markdown(&AttestationInput {
        workspace_name: &f.workspace_name,
        scope,
        systems: &store.tested_systems()?,
        coverage: &store.list_coverage_entries()?,
        findings: &f.findings,
        generated_at_ms,
    });
    // Hosts and coverage notes are not finding fields; the whole text is masked too.
    let (content, in_text) = redactor.redact(&markdown);
    Ok(Exported {
        content,
        secrets_redacted: f.secrets_redacted + in_text,
        findings_count: f.findings.len(),
    })
}
