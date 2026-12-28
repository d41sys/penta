//! Store and domain bridges: the coverage ledger, route extraction, rule generation, threat model.

use super::*;

/// Scan readable UTF-8 files in a confined repository for deterministic security hotspots.
pub fn scan_repo_hotspots(
    repo: &ConfinedRepo,
    max_files: usize,
) -> Result<Vec<HotspotScore>, CodeReviewError> {
    let files = repo.list_files(max_files)?;
    let mut scores = Vec::new();
    for rel_path in files {
        let Ok(content) = repo.read_file_to_string(&rel_path) else {
            continue;
        };
        let scored = scan_text_hotspots(&rel_path, &content);
        if scored.score > 0 || !scored.hotspots.is_empty() {
            scores.push(scored);
        }
    }
    scores.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| b.hotspots.len().cmp(&a.hotspots.len()))
            .then_with(|| a.file_path.cmp(&b.file_path))
    });
    Ok(scores)
}

/// Persist or update review coverage status for a repository file in SQLite.
pub fn upsert_code_review_file_state(
    store: &WorkspaceStore,
    file_path: &str,
    status: CodeReviewStatus,
    updated_at_ms: i64,
) -> Result<CodeReviewFileRecord, StoreError> {
    store.set_code_review_file_status(file_path, status, updated_at_ms)
}

/// List persisted code review file coverage records from SQLite.
pub fn list_code_review_files(
    store: &WorkspaceStore,
    status_filter: Option<CodeReviewStatus>,
    limit: usize,
) -> Result<Vec<CodeReviewFileRecord>, StoreError> {
    store.list_code_review_files(status_filter, limit)
}

/// Compute aggregate file coverage and annotation metrics from SQLite.
pub fn code_review_summary(
    store: &WorkspaceStore,
) -> Result<CodeReviewCoverageSummary, StoreError> {
    store.code_review_coverage_summary()
}

/// Insert or update a line-anchored code review annotation in SQLite.
pub fn upsert_code_review_annotation(
    store: &WorkspaceStore,
    input: &CodeReviewAnnotationInput,
    timestamp_ms: i64,
) -> Result<CodeReviewAnnotationRecord, StoreError> {
    store.add_code_review_annotation(input, timestamp_ms)
}

/// List persisted line-anchored code review annotations from SQLite.
pub fn list_code_review_annotations(
    store: &WorkspaceStore,
    file_path: Option<&str>,
    limit: usize,
) -> Result<Vec<CodeReviewAnnotationRecord>, StoreError> {
    store.list_code_review_annotations(file_path, limit)
}

/// Delete a line-anchored code review annotation by ID from SQLite.
pub fn delete_code_review_annotation(store: &WorkspaceStore, id: &str) -> Result<bool, StoreError> {
    store.delete_code_review_annotation(id)
}

/// Extract HTTP routes deterministically from a confined repository.
pub fn extract_repo_routes(repo: &ConfinedRepo) -> Result<Vec<SourceRoute>, VariantError> {
    extract_routes_from_repo(repo)
}

/// Generate a YAML-injection-proof Opengrep/Semgrep rule from a confirmed finding.
pub fn generate_opengrep_rule(
    input: &VariantFindingInput,
) -> Result<OpengrepVariantRule, VariantError> {
    generate_opengrep_variant_rule(input)
}

/// Generate a deterministic STRIDE & MITRE ATLAS threat model report from architecture input.
pub fn generate_threat_model(
    input: &SystemArchitectureInput,
) -> Result<ThreatModelReport, StrideError> {
    generate_stride_atlas_threat_model(input)
}

// ---- Pane State ---------------------------------------------------------------------------

pub(super) fn refresh_ledger(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                let files = list_code_review_files(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let annotations = list_code_review_annotations(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                Ok::<_, String>((files, annotations, summary))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        |app, _, res| match res {
            Ok((files, annotations, summary)) => {
                app.code_review.file_records = files;
                app.code_review.annotations = annotations;
                app.code_review.coverage_summary = summary;
            }
            Err(err) => {
                app.code_review.review.error = Some(err);
            }
        },
    );
}

pub(super) fn cycle_file_coverage_status(
    app: &mut App,
    file_path: String,
    next_status: CodeReviewStatus,
) {
    let Some(host) = app.host.clone() else {
        return;
    };
    let store = host.store.clone();
    let ts = now_ms();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || {
                upsert_code_review_file_state(&store, &file_path, next_status, ts)
                    .map_err(|e| e.to_string())?;
                let files = list_code_review_files(&store, None, MAX_LEDGER_LIMIT)
                    .map_err(|e| e.to_string())?;
                let summary = code_review_summary(&store).map_err(|e| e.to_string())?;
                Ok::<_, String>((files, summary))
            })
            .await
            .map_err(|e| e.to_string())?
        },
        move |app, _, res| match res {
            Ok((files, summary)) => {
                app.code_review.file_records = files;
                app.code_review.coverage_summary = summary;
                app.toast(
                    Tone::Success,
                    app.format(
                        "code.coverage.marked",
                        &[("status", &app.text(status_key(next_status)))],
                    ),
                );
            }
            Err(err) => {
                app.code_review.review.error = Some(err.clone());
                app.toast(
                    Tone::Danger,
                    app.format("code.coverage.failed", &[("e", &err)]),
                );
            }
        },
    );
}
