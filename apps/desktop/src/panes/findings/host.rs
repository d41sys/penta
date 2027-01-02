//! Async host operations for the Findings pane: loading joined issues/alerts/coverage,
//! bulk triage & delete, inline triage & PoE evidence binding, live HTTP finding retest,
//! passive alert promotion, coverage ledger upsert, lanes, the workspace's remediation SLA, and
//! redacted report export & saving.

use std::collections::HashMap;
use std::sync::Arc;

use agent::{ProxyRoute, RetestCheck, ScriptHistory, run_retest};
use domain::{
    CoverageEntryRecord, FindingEvidenceRecord, FindingLane, FindingRecord, FindingRetestInput,
    FindingRetestRecord, HeaderList, LinkedReport, MachineEffect, PassiveAlertRecord, ReportFormat,
    RetestVerdict, SlaPolicy, TrafficRecord, TrafficScheme, VerdictAnswer, VerdictBy,
    finding_verdict_label,
};
use protect::screenshot::write_markdown_report;
use protect::{HeldSecrets, SecretScanner};
use proxy::{
    AccountLogin, AccountSend, Caller, LoginContext, ReplayError, ReplayOptions, ReplayRequest,
    ReplayResponse, SignInMode, Standing, agent_send_error, confirm_standing, not_signed_in,
    recorded_account, replay_with_options, send_as,
};

use super::model::{
    ExportFormat, IssueRow, RedactedExport, ReportContent, ScannerRedactor, TRIAGE_STATES,
    bind_evidence_in_store, build_retest_evidence_blob, judge_unchecked, load_issue_rows,
    origin_of, poc_request, promote_passive_alert_in_store, render_redacted_export, retest_request,
    validated_report_path,
};
use crate::host::{Host, now_ms, stoppable};

/// All datasets displayed across the Findings pane tabs.
#[derive(Clone, Debug, Default)]
pub struct FindingsSnapshot {
    pub issues: Vec<IssueRow>,
    pub passive_alerts: Vec<PassiveAlertRecord>,
    pub coverage: Vec<CoverageEntryRecord>,
    /// The recorded exchanges the issues point at (their own and their evidence), by id.
    pub exchanges: HashMap<i64, TrafficRecord>,
    /// The workspace's remediation SLA.
    pub sla: SlaPolicy,
}

/// How a hand-written finding's save went.
#[derive(Debug)]
pub enum SaveOutcome {
    /// The finding and its triage row are stored.
    Saved(FindingRecord),
    /// The finding is stored; its triage state, PoE level and note are not (the error says why).
    TriageNotSaved(FindingRecord, String),
}

/// What one retest found, ready to record.
struct RetestRun {
    verdict: RetestVerdict,
    status_code: Option<u16>,
    summary: String,
    evidence: Option<Vec<u8>>,
}

/// The plain retest of a request that `account` sent. An answer counts only while the account
/// is known to have been signed in when it came.
async fn retest_as<'a>(
    account: &AccountLogin,
    req: &ReplayRequest,
    send: impl Fn() -> AccountSend<'a>,
    options: ReplayOptions<'_>,
) -> RetestRun {
    let answer = match send_as(account, req, send(), options).await {
        Ok(answer) => answer,
        Err(err @ ReplayError::SignIn { .. }) => {
            return RetestRun::not_signed_in(agent_send_error(account, &err));
        }
        Err(err) => return RetestRun::not_sent(&err.to_string()),
    };
    let (standing, doubt) = match (answer.standing, url::Url::parse(&req.url)) {
        (Some(standing), _) => (standing, answer.doubt),
        (None, Ok(url)) => confirm_standing(account, answer.by, &url, &send()).await,
        (None, Err(_)) => (Standing::Unknown, None),
    };
    if standing != Standing::Alive {
        return RetestRun::not_signed_in(not_signed_in(
            account.name(),
            doubt.unwrap_or("it is not known to have been signed in when the answer came"),
        ));
    }
    RetestRun::unchecked(&answer.response)
}

impl RetestRun {
    fn not_signed_in(why: String) -> Self {
        Self {
            verdict: RetestVerdict::AuthFailed,
            status_code: None,
            summary: format!("Nothing was concluded. {why}"),
            evidence: None,
        }
    }

    fn unchecked(resp: &ReplayResponse) -> Self {
        if let Some(why) = &resp.cut {
            return Self {
                verdict: RetestVerdict::ExecutionFailed,
                status_code: Some(resp.status_code),
                summary: format!(
                    "{}, so nothing was tested: {why}",
                    if resp.broke_off() {
                        "The answer broke off"
                    } else {
                        "The answer is too long to read whole"
                    }
                ),
                evidence: None,
            };
        }
        let (verdict, summary) =
            judge_unchecked(resp.status_code, resp.body_utf8.len(), resp.duration_ms);
        Self {
            verdict,
            status_code: Some(resp.status_code),
            evidence: Some(build_retest_evidence_blob(resp)),
            summary,
        }
    }

    fn not_sent(why: &str) -> Self {
        Self {
            verdict: RetestVerdict::ExecutionFailed,
            status_code: None,
            summary: format!("The request got no answer, so nothing was tested: {why}"),
            evidence: None,
        }
    }
}

impl Host {
    /// Load findings joined with triage/evidence/retests, passive alerts, and coverage ledger.
    pub fn findings_load(
        &self,
    ) -> impl Future<Output = Result<FindingsSnapshot, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let issues = load_issue_rows(&store)?;
                let passive_alerts = store
                    .all_passive_alerts()
                    .map_err(|e| format!("list passive alerts: {e}"))?;
                let coverage = store
                    .list_coverage_entries()
                    .map_err(|e| format!("list coverage entries: {e}"))?;
                let mut exchanges = HashMap::new();
                let ids = issues.iter().flat_map(|i| {
                    i.finding
                        .traffic_id
                        .into_iter()
                        .chain(i.evidence.iter().map(|e| e.traffic_id))
                });
                for id in ids {
                    if exchanges.contains_key(&id) {
                        continue;
                    }
                    if let Some(r) = store.get_traffic_by_id(id).map_err(|e| e.to_string())? {
                        exchanges.insert(id, r);
                    }
                }
                let sla = store.finding_sla_policy().map_err(|e| e.to_string())?;
                Ok(FindingsSnapshot {
                    issues,
                    passive_alerts,
                    coverage,
                    exchanges,
                    sla,
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Bulk-update triage state for a set of findings.
    pub fn findings_set_triage_state(
        &self,
        ids: Vec<String>,
        triage_state: String,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            if !TRIAGE_STATES.contains(&triage_state.as_str()) {
                return Err(format!("unknown triage state '{triage_state}'"));
            }
            tokio::task::spawn_blocking(move || {
                store
                    .set_findings_triage_state(&ids, &triage_state)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Answer the newer result `seen` of a finding; the verdict in force afterwards, or `None`
    /// when `seen` is no longer the result that disagrees, and nothing was done: the person
    /// answers only what was on screen.
    pub fn findings_answer_new_result(
        &self,
        finding_id: String,
        seen: i64,
        answer: VerdictAnswer,
    ) -> impl Future<Output = Result<Option<&'static str>, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                let open = store
                    .verdict_standings()
                    .map_err(|e| e.to_string())?
                    .remove(&finding_id)
                    .and_then(|s| s.disagrees);
                if open.is_none_or(|row| row.id != seen)
                    || !store
                        .answer_new_result(&finding_id, answer)
                        .map_err(|e| e.to_string())?
                {
                    return Ok(None);
                }
                let rows = store
                    .finding_verdicts(&finding_id)
                    .map_err(|e| e.to_string())?;
                Ok(rows
                    .last()
                    .map(|row| finding_verdict_label(&row.status, &row.triage_status, row.lane)))
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Put a set of findings in `lane`.
    pub fn findings_set_lane(
        &self,
        ids: Vec<String>,
        lane: FindingLane,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .set_findings_lane(&ids, lane)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Store the workspace's remediation SLA.
    pub fn findings_save_sla(
        &self,
        policy: SlaPolicy,
    ) -> impl Future<Output = Result<(), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .set_finding_sla_policy(&policy)
                    .map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Bulk-delete findings (keeping underlying recorded traffic intact).
    pub fn findings_delete(
        &self,
        ids: Vec<String>,
    ) -> impl Future<Output = Result<usize, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store.delete_findings(&ids).map_err(|e| e.to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Save a finding written or edited by hand, with what the person set on it: a triage state
    /// only when picked, a PoE level and note only when written. The store has no transaction
    /// spanning both rows, so a triage write that fails after the finding is stored comes back as
    /// [`SaveOutcome::TriageNotSaved`], not as an error.
    pub fn findings_save(
        &self,
        finding: FindingRecord,
        poe_level: Option<String>,
        triage_status: Option<String>,
        verification_note: Option<String>,
    ) -> impl Future<Output = Result<SaveOutcome, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_finding_by_hand(&finding)
                    .map_err(|e| e.to_string())?;
                let triaged = triage_status
                    .map_or(Ok(0), |state| {
                        store.set_findings_triage_state(std::slice::from_ref(&finding.id), &state)
                    })
                    .and_then(|_| {
                        if poe_level.is_none() && verification_note.is_none() {
                            return Ok(());
                        }
                        store.set_finding_proof(
                            &finding.id,
                            poe_level.as_deref(),
                            verification_note.as_deref(),
                        )
                    });
                Ok(match triaged {
                    Ok(()) => SaveOutcome::Saved(finding),
                    Err(e) => SaveOutcome::TriageNotSaved(finding, e.to_string()),
                })
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Bind a captured traffic exchange as Proof-of-Evidence to a finding.
    pub fn findings_bind_evidence(
        &self,
        finding_id: String,
        traffic_id: i64,
        poe_level: String,
        note: String,
    ) -> impl Future<Output = Result<FindingEvidenceRecord, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                bind_evidence_in_store(&store, finding_id, traffic_id, poe_level, note)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Replay a finding's PoC (or original traffic exchange) through `penta-proxy` under
    /// `penta-policy` operator scope, record the retest verdict, and return the new retest record with what it did to the finding.
    pub fn findings_retest(
        &self,
        finding_id: String,
    ) -> impl Future<Output = Result<(FindingRetestRecord, MachineEffect), String>> + Send + 'static
    {
        let store = self.store.clone();
        let blobs = self.blobs.clone();
        let bus = self.bus.clone();
        let scope = Arc::clone(&self.scope);
        let vault = self.vault.for_operator();
        let sessions = Arc::clone(&self.sessions);
        let traffic = self.traffic();
        let retest = async move {
            let finding = store
                .list_findings()
                .map_err(|e| e.to_string())?
                .into_iter()
                .find(|f| f.id == finding_id)
                .ok_or_else(|| format!("Finding '{finding_id}' not found."))?;

            let saved = store
                .finding_retest_check(&finding_id)
                .map_err(|e| e.to_string())?;
            let run = match saved {
                Some(spec) => {
                    let check: RetestCheck = serde_json::from_str(&spec)
                        .map_err(|e| format!("The saved check cannot be read: {e}"))?;
                    let policy = scope.lock().await.for_operator();
                    let route = ProxyRoute::History {
                        store: &store,
                        blobs: Some(&blobs),
                    };
                    let report = run_retest(
                        &policy,
                        &check,
                        route,
                        Some(&vault),
                        Some(ScriptHistory {
                            store: &store,
                            blobs: &blobs,
                        }),
                        &sessions,
                    )
                    .await;
                    RetestRun {
                        verdict: report.verdict,
                        status_code: report.status_code(),
                        evidence: Some(report.evidence_json()),
                        summary: report.summary,
                    }
                }
                None => {
                    let mut headers = HeaderList::new();
                    let mut body = Vec::new();
                    let mut fallback_req: Option<(String, String)> = None;
                    let mut recorded_origin = None;
                    let mut unsendable = None;

                    if let Some(tid) = finding.traffic_id
                        && let Ok(Some(traffic)) = store.get_traffic_by_id(tid)
                    {
                        let recorded = HeaderList::from_json(&traffic.request_headers_json)
                            .unwrap_or_default();
                        // Rows from before a lost body was noted still say how long it was.
                        let body_lost = traffic.request_body_missing
                            || traffic.request_blob_hash.is_none()
                                && recorded
                                    .get("content-length")
                                    .is_some_and(|length| length.trim() != "0");
                        headers = recorded
                            .into_iter()
                            .filter(|(k, _)| {
                                !k.eq_ignore_ascii_case("host")
                                    && !k.eq_ignore_ascii_case("content-length")
                            })
                            .collect();
                        // A request without its body is another request: it is not sent.
                        if body_lost {
                            unsendable = Some("History does not hold its body".to_string());
                        } else if let Some(hash) = traffic.request_blob_hash.as_deref() {
                            match blobs.get(hash) {
                                Ok(stored) => body = stored,
                                Err(err) => unsendable = Some(format!("its body is gone: {err}")),
                            }
                        }
                        let scheme = match traffic.scheme {
                            TrafficScheme::Https => "https",
                            TrafficScheme::Http => "http",
                            TrafficScheme::Unknown if traffic.host.ends_with(":443") => "https",
                            TrafficScheme::Unknown => "http",
                        };
                        if !traffic.host.trim().is_empty() {
                            let url = format!("{scheme}://{}{}", traffic.host, traffic.path);
                            recorded_origin = origin_of(&url);
                            fallback_req = Some((traffic.method.clone(), url));
                        }
                    }

                    let from_poc = match finding.poc_script.as_deref() {
                        Some(poc) => poc_request(poc)?,
                        None => None,
                    };
                    let (method, url) = from_poc.or(fallback_req).ok_or_else(|| {
                        "Finding has neither a replayable HTTP PoC URL nor a recorded proof exchange."
                            .to_string()
                    })?;

                    // The recorded credentials go only where they were recorded: a PoC that
                    // names another address gets the request without them.
                    let sent = retest_request(recorded_origin.as_ref(), &url, headers, body)?;
                    let left_out = sent.left_out;
                    let policy = scope.lock().await.for_operator();
                    let req = ReplayRequest {
                        method,
                        url: sent.url,
                        headers: sent.headers,
                        body: sent.body,
                    };
                    let options = ReplayOptions {
                        blobs: Some(&blobs),
                        bus: Some(&bus),
                        vault_broker: Some(&vault),
                        actor_label: "operator",
                        typed_target: true,
                        sessions: Some(&sessions),
                        login: proxy::LoginUse::Rules,
                        ..ReplayOptions::default()
                    };
                    // A recorded signed-in request is sent again as the account that sent
                    // it, not as whichever login rule matches.
                    let account = match url::Url::parse(&req.url) {
                        Ok(url) => recorded_account(&store, &url, &req.headers),
                        Err(_) => Ok(None),
                    };
                    let mut run = match (unsendable, account) {
                        (Some(why), _) => RetestRun::not_sent(&why),
                        (None, Err(why)) => RetestRun::not_signed_in(why),
                        (None, Ok(Some((account, headers)))) => {
                            let req = ReplayRequest { headers, ..req };
                            let send = || AccountSend {
                                ctx: LoginContext {
                                    policy: &policy,
                                    store: &store,
                                    blobs: Some(&blobs),
                                    bus: Some(&bus),
                                    vault_broker: None,
                                },
                                sessions: &sessions,
                                caller: Caller::Retest,
                                sign_in: SignInMode::May,
                                refused: &|_| false,
                                tested: &[],
                            };
                            retest_as(&account, &req, send, options).await
                        }
                        // The recorded path is what was proved, so it goes out as recorded.
                        (None, Ok(None)) => {
                            match replay_with_options(&req, &policy, &store, options).await {
                                Ok(resp) => RetestRun::unchecked(&resp),
                                // Nothing was tested, so there is no verdict to record.
                                Err(err @ ReplayError::Vault(_)) => return Err(err.to_string()),
                                Err(err) => RetestRun::not_sent(&err.to_string()),
                            }
                        }
                    };
                    if let Some(words) = left_out {
                        run.summary = format!("{} {words}", run.summary);
                    }
                    run
                }
            };

            let ts = now_ms();
            // Pinned from writing the evidence until the retest row names it.
            let pin = domain::blobs::pin();
            let evidence_blob_hash = run
                .evidence
                .map(|bytes| blobs.put(&bytes, &pin))
                .transpose()
                .map_err(|e| format!("retest evidence not stored: {e}"))?;
            let verdict = run.verdict.as_str().to_string();
            let recorded = store.record_finding_retest_with_events(
                &FindingRetestInput {
                    finding_id: &finding_id,
                    timestamp_ms: ts,
                    verdict: &verdict,
                    status_code: run.status_code,
                    summary: &run.summary,
                    evidence_blob_hash: evidence_blob_hash.as_deref(),
                    given_by: VerdictBy::Run,
                },
                None,
            );
            drop(pin);
            let recorded = recorded.map_err(|e| e.to_string())?;
            let record = FindingRetestRecord {
                id: recorded.retest_id,
                finding_id,
                timestamp_ms: ts,
                verdict,
                status_code: run.status_code,
                summary: run.summary,
                evidence_blob_hash,
                given_by: VerdictBy::Run.as_str().to_string(),
            };
            Ok((record, recorded.effect))
        };
        stoppable(policy::stop::WorkKind::Retest, async move {
            // Its sends keep the workspace's pace, back-off, leases and host rules, and go out
            // as they were proved: no hook changes them.
            let controls = traffic.controls().await?.as_given();
            proxy::with_workspace_controls(controls, retest).await
        })
    }

    /// Promote a passive alert to a finding with triage & evidence binding.
    pub fn findings_promote_passive(
        &self,
        alert_id: i64,
    ) -> impl Future<Output = Result<(FindingRecord, bool), String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || promote_passive_alert_in_store(&store, alert_id))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    /// Persist a validated coverage ledger entry.
    pub fn findings_upsert_coverage(
        &self,
        entry: CoverageEntryRecord,
    ) -> impl Future<Output = Result<CoverageEntryRecord, String>> + Send + 'static {
        let store = self.store.clone();
        async move {
            tokio::task::spawn_blocking(move || {
                store
                    .upsert_coverage_entry(&entry)
                    .map_err(|e| e.to_string())?;
                Ok(entry)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Render a redacted multi-format export for preview/copy/save.
    pub fn findings_generate_export(
        &self,
        format: ExportFormat,
    ) -> impl Future<Output = Result<RedactedExport, String>> + Send + 'static {
        let store = self.store.clone();
        let workspace_name = self.name.clone();
        let scope = Arc::clone(&self.scope);
        let blobs = self.blobs.clone();
        let vault = self.vault.clone();
        async move {
            let hosts = scope.lock().await.allow_hosts().to_vec();
            tokio::task::spawn_blocking(move || {
                let held = HeldSecrets::of(&vault);
                render_redacted_export(&store, &blobs, &workspace_name, &hosts, format, held)
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }

    /// Whether a report named `file_name` is already saved under the workspace's reports.
    pub fn findings_report_exists(
        &self,
        file_name: String,
    ) -> impl Future<Output = Result<bool, String>> + Send + 'static {
        let workspace_dir = self.workspace_dir.clone();
        async move {
            tokio::task::spawn_blocking(move || report_exists(&workspace_dir, &file_name))
                .await
                .map_err(|e| e.to_string())?
        }
    }

    /// Save a redacted export report into `<workspace_dir>/reports/<file_name>`.
    pub fn findings_save_report(
        &self,
        file_name: String,
        content: impl Into<ReportContent>,
    ) -> impl Future<Output = Result<String, String>> + Send + 'static {
        let workspace_dir = self.workspace_dir.clone();
        let content = content.into();
        async move {
            tokio::task::spawn_blocking(move || {
                let path = validated_report_path(&workspace_dir, &file_name)?;
                let clean_name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| "invalid report filename".to_string())?;
                let root = policy::WorkspaceRoot::open(&workspace_dir)
                    .map_err(|e| format!("open workspace root: {e}"))?;
                let rel = std::path::Path::new("reports").join(clean_name);
                // By what the report is, whatever the file is named.
                if let ReportContent::Linked(report) = &content
                    && report.format() == ReportFormat::Markdown
                {
                    let assets = std::path::Path::new("reports").join(asset_dir(&path));
                    // Without screenshots there may still be files of an earlier save to remove.
                    if report.screenshot_count() > 0 || workspace_dir.join(&assets).is_dir() {
                        let judged = judged(&SecretScanner::new(), &path, report);
                        write_markdown_report(&root, &rel, &assets, &judged)
                            .map_err(|e| format!("write {}: {e}", path.display()))?;
                        return Ok(path.display().to_string());
                    }
                }
                let safe_content = report_content_to_write(&path, &content)?;
                root.write_bytes(&rel, safe_content.as_bytes())
                    .map_err(|e| format!("write {}: {e}", path.display()))?;
                Ok(path.display().to_string())
            })
            .await
            .map_err(|e| e.to_string())?
        }
    }
}

/// The redaction gate run right before a report is written: secret-like text is redacted, except
/// in a PDF, whose cross-reference table records byte offsets so it cannot be edited after
/// layout. Its fields were redacted before, and anything found now in the text drawn refuses the
/// save. That text is what the layout kept, not read from the file, whatever the file's name.
pub(super) fn report_content_to_write(
    path: &std::path::Path,
    content: &ReportContent,
) -> Result<String, String> {
    let scanner = SecretScanner::new();
    let content = match content {
        ReportContent::Pdf(report) => {
            // What the vault holds was masked when the report was rendered.
            let redactor = ScannerRedactor(scanner, HeldSecrets::default());
            return Ok(report.checked(&redactor)?.to_string());
        }
        ReportContent::Linked(report) => {
            let judged = judged(&scanner, path, report);
            return Ok(if judged.format() == ReportFormat::Html {
                judged.inline()
            } else {
                judged.linked(&asset_dir(path))
            });
        }
        ReportContent::Text(text) => text,
    };
    Ok(gate(&scanner, path, content))
}

/// The gate over a report that is still to be given its pictures, as what it is written in.
fn judged(scanner: &SecretScanner, path: &std::path::Path, report: &LinkedReport) -> LinkedReport {
    let as_written = path.with_extension(if report.format() == ReportFormat::Html {
        "html"
    } else {
        "md"
    });
    report
        .clone()
        .map_text(|text| gate(scanner, &as_written, text))
}

/// The directory beside a Markdown report that holds the screenshots it links.
pub(super) fn asset_dir(path: &std::path::Path) -> String {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("report");
    format!("{stem}.assets")
}

fn gate(scanner: &SecretScanner, path: &std::path::Path, content: &str) -> String {
    // The HTML report's fields were masked before it was rendered; each piece of text between
    // two angle brackets is judged alone, so that no mask takes the markup after it.
    let (safe_content, _) = if path.extension().is_some_and(|e| e == "html") {
        scanner.redact_safe_markup(content)
    } else {
        scanner.redact_safe_file(path, content)
    };
    safe_content
}

/// Whether the report `file_name` is already saved under the workspace's `reports` folder.
pub(super) fn report_exists(
    workspace_dir: &std::path::Path,
    file_name: &str,
) -> Result<bool, String> {
    let path = validated_report_path(workspace_dir, file_name)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "invalid report filename".to_string())?;
    let root = policy::WorkspaceRoot::open(workspace_dir)
        .map_err(|e| format!("open workspace root: {e}"))?;
    match root.read_dir(Some(std::path::Path::new("reports")), REPORT_LISTING_CAP) {
        // A volume that ignores case makes `Report.html` the file `report.html`: when in doubt, ask.
        Ok(entries) => Ok(entries.iter().any(|e| e.name.eq_ignore_ascii_case(name))),
        Err(policy::FsConfinementError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok(false)
        }
        Err(e) => Err(format!("list reports: {e}")),
    }
}

/// The most entries of the reports folder looked through for a name.
const REPORT_LISTING_CAP: usize = 100_000;
