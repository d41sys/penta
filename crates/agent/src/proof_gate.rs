//! The path a finding takes into the store: a validated draft, cited evidence checked in code,
//! an L3 proof run by the harness, then one write that records the verdict. A finding that fails
//! a gate is stored as dismissed with the reason; a draft missing an id, a CWE or CVSS metrics is
//! an error and stores nothing.

use std::path::Path;

use domain::blobs::{BlobError, BlobStore};
use domain::{
    CvssV4Metrics, FindingEvidenceRecord, FindingLane, FindingRecord, FindingTriageRecord,
    PocReplayRecord, StoreError, WorkspaceStore, compute_finding_fingerprint, severity_label,
};
use policy::ScopePolicy;
use serde_json::Value;
use thiserror::Error;

use crate::evidence::{EvidenceClaim, check_evidence};
use crate::verifier::{
    DismissalReason, FindingStage, Oracle, PocProof, PocRequest, ProofLevel, ProofReport,
    VerifyError, run_proof,
};

const MAX_ID_CHARS: usize = 128;
const MAX_TITLE_CHARS: usize = 300;
const MAX_TEXT_CHARS: usize = 8_000;

/// Every problem with a draft, so a caller can fix them in one pass.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("invalid finding: {}", problems.join("; "))]
pub struct DraftError {
    pub problems: Vec<String>,
}

/// A finding as a model proposes it. No field has a default: identity, class and the metrics
/// that determine severity must come from the caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingDraft {
    pub id: String,
    pub title: String,
    /// Normalised `CWE-<n>`.
    pub cwe: String,
    pub metrics: CvssV4Metrics,
    pub summary: String,
    /// What was considered that would argue against this finding. Required to pass L2.
    pub counterevidence: Option<String>,
}

fn normalize_cwe(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    let digits = upper.strip_prefix("CWE-")?;
    let n: u32 = digits
        .parse()
        .ok()
        .filter(|n| *n > 0 && digits.len() <= 6)?;
    Some(format!("CWE-{n}"))
}

impl TryFrom<&Value> for FindingDraft {
    type Error = DraftError;

    fn try_from(v: &Value) -> Result<Self, DraftError> {
        let mut problems = Vec::new();
        let mut text = |key: &str, max: usize, required: bool| -> Option<String> {
            match v.get(key).and_then(Value::as_str).map(str::trim) {
                Some(s) if !s.is_empty() && s.chars().count() <= max => Some(s.to_string()),
                Some(s) if s.chars().count() > max => {
                    problems.push(format!("'{key}' is longer than {max} characters"));
                    None
                }
                _ => {
                    if required {
                        problems.push(format!("missing '{key}'"));
                    }
                    None
                }
            }
        };
        let id = text("finding_id", MAX_ID_CHARS, true);
        let title = text("title", MAX_TITLE_CHARS, true);
        let cwe_raw = text("cwe", 32, true);
        let summary = text("summary", MAX_TEXT_CHARS, false);
        let counterevidence = text("counterevidence", MAX_TEXT_CHARS, false);

        if let Some(id) = &id
            && !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            problems.push("'finding_id' may only contain letters, digits, '-', '_' and '.'".into());
        }
        let cwe = cwe_raw.and_then(|raw| {
            let parsed = normalize_cwe(&raw);
            if parsed.is_none() {
                problems.push(format!("'cwe' must look like CWE-79, got '{raw}'"));
            }
            parsed
        });
        let metrics = match v.get("cvss_metrics") {
            None => {
                problems.push("missing 'cvss_metrics'".to_string());
                None
            }
            Some(m) => match CvssV4Metrics::try_from(m) {
                Ok(m) => Some(m),
                Err(e) => {
                    problems.extend(e.problems.into_iter().map(|p| format!("cvss_metrics: {p}")));
                    None
                }
            },
        };
        match (id, title, cwe, metrics) {
            (Some(id), Some(title), Some(cwe), Some(metrics)) if problems.is_empty() => Ok(Self {
                id,
                title,
                cwe,
                metrics,
                summary: summary.unwrap_or_default(),
                counterevidence,
            }),
            _ => Err(DraftError { problems }),
        }
    }
}

/// A `verify_poc` tool call, parsed. The roles name credentials a caller may attach to the
/// attack and control requests; the gate itself never sees secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSubmission {
    pub draft: FindingDraft,
    pub proof: PocProof,
    pub evidence: EvidenceClaim,
    pub attack_role: Option<String>,
    pub control_role: Option<String>,
}

fn request_part(
    v: &Value,
    key: &str,
    problems: &mut Vec<String>,
) -> Option<(PocRequest, Option<String>)> {
    let Some(Value::Object(obj)) = v.get(key) else {
        problems.push(format!("missing '{key}' request object"));
        return None;
    };
    let mut obj = obj.clone();
    let role = match obj.remove("role") {
        None | Some(Value::Null) => None,
        Some(Value::String(r)) => Some(r),
        Some(_) => {
            problems.push(format!("{key}.role must be a string"));
            None
        }
    };
    match serde_json::from_value::<PocRequest>(Value::Object(obj)) {
        Ok(req) => Some((req, role)),
        Err(e) => {
            problems.push(format!("{key}: {e}"));
            None
        }
    }
}

/// Parse the arguments of a `verify_poc` call: `finding_id`, `title`, `cwe`, `cvss_metrics`,
/// `summary`, `counterevidence`, `attack`, `control`, `oracle` and `evidence`. Every problem is
/// reported at once.
pub fn parse_submission(args: &Value) -> Result<ParsedSubmission, DraftError> {
    let mut problems = Vec::new();
    let draft = match FindingDraft::try_from(args) {
        Ok(d) => Some(d),
        Err(e) => {
            problems.extend(e.problems);
            None
        }
    };
    let attack = request_part(args, "attack", &mut problems);
    let control = request_part(args, "control", &mut problems);
    let oracle = match args.get("oracle") {
        None => {
            problems.push("missing 'oracle'".to_string());
            None
        }
        Some(o) => match serde_json::from_value::<Oracle>(o.clone()) {
            Ok(o) => Some(o),
            Err(e) => {
                problems.push(format!("oracle: {e}"));
                None
            }
        },
    };
    let evidence = match args.get("evidence") {
        None => {
            problems.push("missing 'evidence'".to_string());
            None
        }
        Some(e) => match serde_json::from_value::<EvidenceClaim>(e.clone()) {
            Ok(e) => Some(e),
            Err(e) => {
                problems.push(format!("evidence: {e}"));
                None
            }
        },
    };
    match (draft, attack, control, oracle, evidence) {
        (
            Some(draft),
            Some((attack, attack_role)),
            Some((control, control_role)),
            Some(oracle),
            Some(evidence),
        ) if problems.is_empty() => Ok(ParsedSubmission {
            draft,
            proof: PocProof {
                attack,
                control,
                oracle,
            },
            evidence,
            attack_role,
            control_role,
        }),
        _ => Err(DraftError { problems }),
    }
}

/// What the gate decided, and the stored record.
#[derive(Debug, Clone)]
pub enum GateOutcome {
    /// L3 reached; the finding is stored as verified.
    Verified {
        finding: FindingRecord,
        report: ProofReport,
    },
    /// A gate failed; the finding is stored as dismissed with `reason`.
    Dismissed {
        finding: FindingRecord,
        reason: DismissalReason,
        /// The proof report when the PoC ran, `None` when an earlier gate stopped it.
        report: Option<ProofReport>,
    },
}

impl GateOutcome {
    /// The stored record.
    #[must_use]
    pub const fn finding(&self) -> &FindingRecord {
        match self {
            Self::Verified { finding, .. } | Self::Dismissed { finding, .. } => finding,
        }
    }

    /// A short, serializable verdict for a tool result.
    #[must_use]
    pub fn to_json(&self) -> Value {
        match self {
            Self::Verified { finding, report } => serde_json::json!({
                "stage": FindingStage::Verified.as_str(),
                "finding_id": finding.id,
                "poe_level": report.level.as_str(),
                "severity": finding.severity,
                "attack_status": report.attack.status,
                "control_status": report.control.as_ref().map(|c| c.status),
                "curl": report.curl_command,
            }),
            Self::Dismissed {
                finding, reason, ..
            } => serde_json::json!({
                "stage": FindingStage::Dismissed.as_str(),
                "finding_id": finding.id,
                "reason": reason,
                "note": reason.note(),
            }),
        }
    }
}

#[derive(Debug, Error)]
pub enum GateError {
    #[error(transparent)]
    Draft(#[from] DraftError),
    #[error("proof could not run: {0}")]
    Verify(#[from] VerifyError),
    #[error("could not store the finding: {0}")]
    Store(#[from] StoreError),
    #[error("could not store the proof artifacts: {0}")]
    Blob(#[from] BlobError),
    #[error("could not serialize proof artifacts: {0}")]
    Serde(#[from] serde_json::Error),
}

/// Where the gate reads from and writes to.
#[derive(Debug)]
pub struct GateContext<'a> {
    pub policy: &'a ScopePolicy,
    pub store: &'a WorkspaceStore,
    pub blobs: Option<&'a BlobStore>,
    /// Root that `code_refs` are read from, through the confined filesystem capability.
    pub repo_root: Option<&'a Path>,
    pub proxy_url: Option<&'a str>,
    pub now_ms: i64,
}

fn record(
    draft: &FindingDraft,
    severity: &str,
    stage: FindingStage,
    proof: &PocProof,
    claim: &EvidenceClaim,
    curl: Option<String>,
    now_ms: i64,
) -> FindingRecord {
    FindingRecord {
        id: draft.id.clone(),
        title: draft.title.clone(),
        severity: severity.to_string(),
        vuln_class: draft.cwe.clone(),
        status: stage.as_str().to_string(),
        asset_id: None,
        traffic_id: claim.traffic_ids.first().copied(),
        summary: draft.summary.clone(),
        poc_script: curl.or_else(|| Some(proof.attack.to_curl_command())),
        created_at_ms: now_ms,
    }
}

/// Run the gates for `draft` in order (evidence, counterevidence, PoC) and store the verdict.
///
/// An `Err` means nothing was decided: the draft was invalid, the proof could not run (policy
/// denial, transport failure, bad spec) or a write failed. The proof's three requests are sent
/// only after evidence and counterevidence pass.
pub async fn submit_finding(
    ctx: &GateContext<'_>,
    draft: &FindingDraft,
    proof: &PocProof,
    claim: &EvidenceClaim,
) -> Result<GateOutcome, GateError> {
    let score = draft.metrics.score().map_err(|e| DraftError {
        problems: vec![e.to_string()],
    })?;
    let severity = severity_label(&score).to_string();
    let fp = fingerprint(draft, proof);
    let dismiss = |reason: DismissalReason, level: ProofLevel, report: Option<ProofReport>| {
        let finding = record(
            draft,
            &severity,
            FindingStage::Dismissed,
            proof,
            claim,
            None,
            ctx.now_ms,
        );
        store_dismissed(ctx, &fp, &finding, &score.vector, &reason, level).map(|()| {
            GateOutcome::Dismissed {
                finding,
                reason,
                report,
            }
        })
    };

    if let Err(errors) = check_evidence(ctx.store, ctx.blobs, ctx.repo_root, claim) {
        let why = errors
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Ok(dismiss(
            DismissalReason::EvidenceMissing(why),
            ProofLevel::L1Claim,
            None,
        )?);
    }
    if draft
        .counterevidence
        .as_deref()
        .is_none_or(|c| c.trim().is_empty())
    {
        return Ok(dismiss(
            DismissalReason::NoCounterevidence,
            ProofLevel::L1Claim,
            None,
        )?);
    }

    let report = run_proof(ctx.policy, proof, ctx.proxy_url).await?;
    if let Some(reason) = report.dismissal.clone() {
        return Ok(dismiss(reason, ProofLevel::L2Evidence, Some(report))?);
    }

    let finding = record(
        draft,
        &severity,
        FindingStage::Verified,
        proof,
        claim,
        Some(report.curl_command.clone()),
        ctx.now_ms,
    );
    store_verified(ctx, &fp, &finding, &score.vector, claim, &report)?;
    Ok(GateOutcome::Verified { finding, report })
}

fn fingerprint(draft: &FindingDraft, proof: &PocProof) -> String {
    let host = url::Url::parse(&proof.attack.url)
        .ok()
        .and_then(|u| u.host_str().map(ToString::to_string))
        .unwrap_or_else(|| "workspace".to_string());
    compute_finding_fingerprint(&draft.cwe, &host, &proof.attack.url)
}

fn store_dismissed(
    ctx: &GateContext<'_>,
    fingerprint: &str,
    finding: &FindingRecord,
    vector: &str,
    reason: &DismissalReason,
    level: ProofLevel,
) -> Result<(), StoreError> {
    ctx.store.upsert_finding(finding)?;
    ctx.store
        .set_finding_cvss4_vector(&finding.id, vector, ctx.now_ms)?;
    ctx.store
        .set_findings_lane(std::slice::from_ref(&finding.id), FindingLane::Refuted)?;
    ctx.store.upsert_finding_triage(&FindingTriageRecord {
        finding_id: finding.id.clone(),
        fingerprint: fingerprint.to_string(),
        poe_level: level.as_str().to_string(),
        triage_status: "pending".to_string(),
        verification_note: format!("Dismissed: {}", reason.note()),
        updated_at_ms: ctx.now_ms,
    })
}

fn store_verified(
    ctx: &GateContext<'_>,
    fingerprint: &str,
    finding: &FindingRecord,
    vector: &str,
    claim: &EvidenceClaim,
    report: &ProofReport,
) -> Result<(), GateError> {
    ctx.store.upsert_finding(finding)?;
    ctx.store
        .set_finding_cvss4_vector(&finding.id, vector, ctx.now_ms)?;
    ctx.store
        .set_findings_lane(std::slice::from_ref(&finding.id), FindingLane::Exploited)?;
    ctx.store.upsert_finding_triage(&FindingTriageRecord {
        finding_id: finding.id.clone(),
        fingerprint: fingerprint.to_string(),
        poe_level: report.level.as_str().to_string(),
        triage_status: "confirmed".to_string(),
        verification_note: "Oracle held on the attack and on a fresh replay and failed on the control."
            .to_string(),
        updated_at_ms: ctx.now_ms,
    })?;
    let mut ids = claim.traffic_ids.clone();
    ids.sort_unstable();
    ids.dedup();
    for traffic_id in ids {
        ctx.store.bind_finding_evidence(&FindingEvidenceRecord {
            id: 0,
            finding_id: finding.id.clone(),
            traffic_id,
            poe_level: ProofLevel::L2Evidence.as_str().to_string(),
            note: "Cited by the finding and found in the workspace.".to_string(),
            created_at_ms: ctx.now_ms,
        })?;
    }

    // Pinned from writing the blobs until the replay row names them.
    let pin = domain::blobs::pin();
    let manifest_hash = match ctx.blobs {
        Some(blobs) => {
            let put = |obs: &crate::verifier::Observation| blobs.put(&obs.to_blob_json(), &pin);
            let attack = put(&report.attack)?;
            let control = report.control.as_ref().map(put).transpose()?;
            let replay = report.replay.as_ref().map(put).transpose()?;
            let manifest = serde_json::json!({
                "attack": attack, "control": control, "replay": replay,
            });
            Some(blobs.put(manifest.to_string().as_bytes(), &pin)?)
        }
        None => None,
    };
    ctx.store.record_poc_replay(&PocReplayRecord {
        id: 0,
        finding_id: finding.id.clone(),
        timestamp_ms: ctx.now_ms,
        passed: true,
        exit_code: 0,
        evidence_blob_hash: manifest_hash,
    })?;
    drop(pin);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use domain::{TrafficRecord, TrafficScheme, TrafficState, TrafficTool};
    use serde_json::json;

    use super::*;
    use crate::test_support::serve;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn traffic() -> TrafficRecord {
        TrafficRecord {
            id: 0,
            timestamp_ms: 1,
            method: "GET".to_string(),
            host: "127.0.0.1".to_string(),
            path: "/search".to_string(),
            status_code: 200,
            request_blob_hash: None,
            response_blob_hash: None,
            request_headers_json: "[]".to_string(),
            response_headers_json: "[]".to_string(),
            scheme: TrafficScheme::Http,
            tool: TrafficTool::default(),
            http_version: String::new(),
            state: TrafficState::default(),
            state_reason: String::new(),
        }
    }

    fn args(addr: std::net::SocketAddr, traffic_id: i64) -> Value {
        json!({
            "finding_id": "F-XSS-1",
            "title": "Reflected XSS in /search",
            "cwe": "cwe-79",
            "summary": "q is echoed without encoding",
            "cvss_metrics": {
                "AV": "N", "AC": "L", "AT": "N", "PR": "N", "UI": "P",
                "VC": "N", "VI": "N", "VA": "N", "SC": "L", "SI": "L", "SA": "N"
            },
            "attack": {
                "method": "GET",
                "url": format!("http://{addr}/search?q=%3Csvg%2Fonload%3Dalert(1)%3E")
            },
            "control": { "method": "GET", "url": format!("http://{addr}/search?q=harmless") },
            "oracle": { "type": "body_regex", "pattern": "<svg/onload=alert\\(1\\)>" },
            "evidence": { "traffic_ids": [traffic_id] },
            "counterevidence": "A benign q value is not reflected as markup."
        })
    }

    fn reflecting_server() -> (
        Arc<AtomicUsize>,
        impl std::future::Future<Output = Result<std::net::SocketAddr, Box<dyn std::error::Error>>>,
    ) {
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        let fut = serve(move |target, _| {
            counter.fetch_add(1, Ordering::SeqCst);
            let query = target.split_once('?').map_or("", |(_, q)| q);
            let q = url::form_urlencoded::parse(query.as_bytes())
                .find(|(k, _)| k == "q")
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default();
            (200, format!("<html>results for {q}</html>"), Duration::ZERO)
        });
        (hits, fut)
    }

    fn scratch_dir() -> Result<std::path::PathBuf, std::io::Error> {
        let dir = std::env::temp_dir().join(format!(
            "penta-gate-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[tokio::test]
    async fn a_real_reflected_xss_reaches_l3_and_is_stored_with_its_proof() -> TestResult {
        let (_, server) = reflecting_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let dir = scratch_dir()?;
        let blobs = BlobStore::open(dir.join("blobs"))?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: Some(&blobs),
            repo_root: None,
            proxy_url: None,
            now_ms: 5,
        };
        let parsed = parse_submission(&args(addr, traffic_id))?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;

        let GateOutcome::Verified { finding, report } = &outcome else {
            return Err(format!("expected Verified, got {:?}", outcome.to_json()).into());
        };
        assert_eq!(report.level, ProofLevel::L3Replayed);
        // Severity comes from the metrics (CVSS-B 5.1 is medium), not from the caller.
        assert_eq!(finding.severity, "medium");
        assert_eq!(finding.vuln_class, "CWE-79");

        let stored = store.list_findings()?;
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].status, "verified");
        assert_eq!(store.list_finding_triages()?[0].poe_level, "L3");
        assert_eq!(store.list_finding_triages()?[0].triage_status, "confirmed");
        assert_eq!(store.list_finding_evidence(Some("F-XSS-1"))?.len(), 1);
        assert_eq!(store.list_finding_cvss4_vectors()?.len(), 1);

        // The replay row names a manifest of the three observations.
        let replays = store.list_poc_replays("F-XSS-1")?;
        let manifest_hash = replays[0].evidence_blob_hash.clone().ok_or("manifest")?;
        let manifest: Value = serde_json::from_slice(&blobs.get(&manifest_hash)?)?;
        for key in ["attack", "control", "replay"] {
            let hash = manifest[key].as_str().ok_or(key)?;
            let obs: Value = serde_json::from_slice(&blobs.get(hash)?)?;
            assert_eq!(obs["status"], 200);
        }
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[tokio::test]
    async fn an_always_matching_page_is_stored_as_dismissed_at_the_control_step() -> TestResult {
        let addr = serve(|_, _| {
            (
                200,
                "<svg/onload=alert(1)> is on every page".to_string(),
                Duration::ZERO,
            )
        })
        .await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: None,
            proxy_url: None,
            now_ms: 5,
        };
        let parsed = parse_submission(&args(addr, traffic_id))?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
        let GateOutcome::Dismissed { reason, .. } = outcome else {
            return Err("an always-matching page must not verify".into());
        };
        assert_eq!(reason, DismissalReason::OracleHeldOnControl);

        let stored = store.list_findings()?;
        assert_eq!(stored[0].status, "dismissed");
        let triage = &store.list_finding_triages()?[0];
        assert_eq!(triage.poe_level, "L2");
        assert!(triage.verification_note.contains("control"));
        assert!(store.list_poc_replays("F-XSS-1")?.is_empty());
        let lanes = store.list_finding_lifecycles()?;
        assert_eq!(lanes[0].lane, FindingLane::Refuted);
        Ok(())
    }

    #[tokio::test]
    async fn a_missing_traffic_id_is_refused_before_anything_is_sent() -> TestResult {
        let (hits, server) = reflecting_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: None,
            proxy_url: None,
            now_ms: 5,
        };
        let parsed = parse_submission(&args(addr, 4_242))?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
        let GateOutcome::Dismissed {
            reason, finding, ..
        } = outcome
        else {
            return Err("a finding citing a missing traffic id must not verify".into());
        };
        assert!(matches!(&reason, DismissalReason::EvidenceMissing(why) if why.contains("4242")));
        assert_eq!(finding.status, "dismissed");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "no request is sent before L2 passes"
        );
        assert!(
            store
                .list_findings()?
                .iter()
                .all(|f| f.status != "verified")
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_finding_without_counterevidence_cannot_pass_l2() -> TestResult {
        let (hits, server) = reflecting_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let traffic_id = store.record_traffic(&traffic())?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: None,
            proxy_url: None,
            now_ms: 5,
        };
        for blank in [json!(null), json!("   ")] {
            let mut a = args(addr, traffic_id);
            a["counterevidence"] = blank;
            let parsed = parse_submission(&a)?;
            let outcome =
                submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
            assert!(matches!(
                outcome,
                GateOutcome::Dismissed {
                    reason: DismissalReason::NoCounterevidence,
                    ..
                }
            ));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        Ok(())
    }

    #[tokio::test]
    async fn an_excerpt_that_does_not_match_the_repo_is_dismissed() -> TestResult {
        let (hits, server) = reflecting_server();
        let addr = server.await?;
        let store = WorkspaceStore::open_in_memory()?;
        let dir = scratch_dir()?;
        std::fs::write(dir.join("a.rs"), "let q = escape(user);\n")?;
        let policy = ScopePolicy::new(vec![addr.to_string()], vec![], true);
        let ctx = GateContext {
            policy: &policy,
            store: &store,
            blobs: None,
            repo_root: Some(&dir),
            proxy_url: None,
            now_ms: 5,
        };
        let mut a = args(addr, 0);
        a["evidence"] = json!({ "code_refs": [{
            "path": "a.rs", "line_start": 1, "line_end": 1, "excerpt": "let q = user;"
        }]});
        let parsed = parse_submission(&a)?;
        let outcome = submit_finding(&ctx, &parsed.draft, &parsed.proof, &parsed.evidence).await?;
        assert!(matches!(
            outcome,
            GateOutcome::Dismissed {
                reason: DismissalReason::EvidenceMissing(_),
                ..
            }
        ));
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        std::fs::remove_dir_all(dir)?;
        Ok(())
    }

    #[test]
    fn a_draft_missing_id_cwe_or_metrics_is_an_error_naming_every_gap() {
        let Err(err) = parse_submission(&json!({
            "title": "t",
            "cwe": "not-a-cwe",
            "cvss_metrics": { "AV": "N" }
        })) else {
            panic!("an incomplete draft must be an error");
        };
        let all = err.problems.join(" | ");
        for needle in [
            "missing 'finding_id'",
            "'cwe' must look like CWE-79",
            "missing metric AC",
            "missing 'attack'",
            "missing 'control'",
            "missing 'oracle'",
            "missing 'evidence'",
        ] {
            assert!(all.contains(needle), "{needle} not in {all}");
        }
        // No severity, id or CWE is ever filled in for the caller.
        let Err(err) = FindingDraft::try_from(&json!({})) else {
            panic!("an empty draft must be an error");
        };
        assert!(err.problems.len() >= 4);
    }

    #[test]
    fn an_out_of_band_oracle_and_a_free_text_severity_are_not_accepted() -> TestResult {
        let mut a = args("127.0.0.1:1".parse()?, 1);
        a["oracle"] = json!({ "type": "oob_hit", "token": "t" });
        assert!(
            parse_submission(&a)
                .is_err_and(|e| e.problems.iter().any(|p| p.starts_with("oracle:")))
        );

        // A `severity` field is simply not read: severity is derived from the metrics.
        let mut b = args("127.0.0.1:1".parse()?, 1);
        b["severity"] = json!("critical");
        let parsed = parse_submission(&b)?;
        assert_eq!(severity_label(&parsed.draft.metrics.score()?), "medium");
        Ok(())
    }
}
