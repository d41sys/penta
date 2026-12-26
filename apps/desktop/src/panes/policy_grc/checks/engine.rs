//! What the tools run: the audit, the abuse-control test and the compliance engines.

use super::*;
use protect::SecretScanner;

pub struct AceFormDraft<'a> {
    pub scenario: AceScenarioKind,
    pub target_url: &'a str,
    pub method: &'a str,
    pub max_requests_raw: &'a str,
    pub min_delay_ms_raw: &'a str,
    pub block_statuses_raw: &'a str,
    pub block_markers_raw: &'a str,
    pub body_template: &'a str,
    pub stop_on_first_block: bool,
}

/// Parse comma/whitespace-separated HTTP status codes for ACE block detection.
pub(super) fn parse_ace_block_statuses(raw: &str) -> Result<Vec<u16>, String> {
    let mut out = Vec::new();
    for tok in raw.split([',', ';', ' ', '\n', '\t']) {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            continue;
        }
        let code = trimmed
            .parse::<u16>()
            .map_err(|_| format!("Invalid HTTP status code '{trimmed}'."))?;
        if !(100..=599).contains(&code) {
            return Err(format!(
                "HTTP status code '{code}' must be within 100..=599."
            ));
        }
        if !out.contains(&code) {
            out.push(code);
        }
    }
    Ok(out)
}

/// Parse comma- or newline-separated response body markers for ACE block detection.
#[must_use]
pub(super) fn parse_ace_block_markers(raw: &str) -> Vec<String> {
    raw.split([',', '\n', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Build a bounded, validated [`AceConfig`] from the pane's form fields.
///
/// Caps `max_requests` strictly at `1..=MAX_ACE_REQUESTS` and `min_delay_ms` at
/// `0..=MAX_ACE_DELAY_MS` before invoking [`run_abuse_control_test_with_pacer`].
pub(super) fn build_ace_config(draft: &AceFormDraft<'_>) -> Result<AceConfig, String> {
    let target_url = draft.target_url.trim();
    if target_url.is_empty() {
        return Err("Target URL must not be empty.".to_string());
    }
    let method = draft.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err("HTTP method must be a valid ASCII token (e.g. GET, POST).".to_string());
    }
    let max_requests = draft
        .max_requests_raw
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("Max requests must be an integer in 1..={MAX_ACE_REQUESTS}."))?;
    if max_requests == 0 || max_requests > MAX_ACE_REQUESTS {
        return Err(format!(
            "Max requests must be within 1..={MAX_ACE_REQUESTS} (got {max_requests})."
        ));
    }
    let min_delay_ms =
        if draft.min_delay_ms_raw.trim().is_empty() {
            0
        } else {
            draft.min_delay_ms_raw.trim().parse::<u64>().map_err(|_| {
                format!("Min delay must be an integer in 0..={MAX_ACE_DELAY_MS} ms.")
            })?
        };
    if min_delay_ms > MAX_ACE_DELAY_MS {
        return Err(format!(
            "Min delay must be <= {MAX_ACE_DELAY_MS} ms (got {min_delay_ms} ms)."
        ));
    }
    let block_statuses = parse_ace_block_statuses(draft.block_statuses_raw)?;
    let block_body_markers = parse_ace_block_markers(draft.block_markers_raw);
    if block_statuses.is_empty() && block_body_markers.is_empty() {
        return Err("Provide at least one block status code or block body marker.".to_string());
    }
    let body_template = if draft.body_template.trim().is_empty() {
        None
    } else {
        Some(draft.body_template.to_string())
    };
    let mut headers = HeaderList::new();
    if body_template.is_some() {
        headers.push("Content-Type", "application/json");
    }

    Ok(AceConfig {
        target_url: target_url.to_string(),
        method,
        headers,
        body_template,
        scenario: draft.scenario,
        max_requests,
        min_delay_ms,
        block_statuses,
        block_body_markers,
        stop_on_first_block: draft.stop_on_first_block,
    })
}

/// Filter [`PolicySspmFinding`] entries by domain and case-insensitive substring query.
#[must_use]
pub(super) fn filter_policy_findings<'a>(
    findings: &'a [PolicySspmFinding],
    domain: DomainFilter,
    query: &str,
) -> Vec<&'a PolicySspmFinding> {
    let needle = query.trim().to_ascii_lowercase();
    findings
        .iter()
        .filter(|f| domain.matches(f.domain))
        .filter(|f| {
            if needle.is_empty() {
                return true;
            }
            f.control_id.to_ascii_lowercase().contains(&needle)
                || f.title.to_ascii_lowercase().contains(&needle)
                || f.resource.to_ascii_lowercase().contains(&needle)
                || f.evidence.to_ascii_lowercase().contains(&needle)
                || f.remediation.to_ascii_lowercase().contains(&needle)
                || f.compliance_refs
                    .iter()
                    .any(|r| r.to_ascii_lowercase().contains(&needle))
        })
        .collect()
}

/// Run the combined Policy-as-Code + SSPM audit over the 3 editable policy texts + SSPM JSON.
pub(super) fn run_policy_sspm_from_inputs(
    opa_rego: &str,
    kyverno_yaml: &str,
    terraform_hcl: &str,
    sspm_json: &str,
) -> Result<PolicySspmReport, String> {
    for (name, text) in [
        ("Rego", opa_rego),
        ("Kyverno", kyverno_yaml),
        ("Terraform", terraform_hcl),
        ("SSPM", sspm_json),
    ] {
        input_checked(text, name)?;
    }
    let snapshots: Vec<SspmSnapshot> = if sspm_json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(sspm_json)
            .map_err(|err| format!("Invalid SSPM snapshot JSON array: {err}"))?
    };
    let mut artifacts = Vec::new();
    if !opa_rego.trim().is_empty() {
        artifacts.push(PolicyArtifact {
            path: "policies/authz/gateway.rego".to_string(),
            kind: PolicyArtifactKind::OpaRego,
            content: opa_rego.to_string(),
        });
    }
    if !kyverno_yaml.trim().is_empty() {
        artifacts.push(PolicyArtifact {
            path: "k8s/kyverno/admission-baseline.yaml".to_string(),
            kind: PolicyArtifactKind::KyvernoYaml,
            content: kyverno_yaml.to_string(),
        });
    }
    if !terraform_hcl.trim().is_empty() {
        artifacts.push(PolicyArtifact {
            path: "infra/terraform/prod-iam-net.tf".to_string(),
            kind: PolicyArtifactKind::TerraformHcl,
            content: terraform_hcl.to_string(),
        });
    }
    audit_policy_and_sspm(&artifacts, &snapshots).map_err(|err| err.to_string())
}

// ---- Pane State ---------------------------------------------------------------------------

pub(super) fn run_policy_sspm_action(app: &mut App, notify: bool) {
    let opa = app.policy_grc.checks.opa_input.clone();
    let kyverno = app.policy_grc.checks.kyverno_input.clone();
    let terraform = app.policy_grc.checks.terraform_input.clone();
    let sspm = app.policy_grc.checks.sspm_input.clone();

    if [&opa, &kyverno, &terraform, &sspm]
        .iter()
        .all(|t| t.trim().is_empty())
    {
        app.policy_grc.checks.policy_report = None;
        app.policy_grc.checks.policy_error = None;
        return;
    }
    app.policy_grc.checks.policy_gen += 1;
    let gen_ = app.policy_grc.checks.policy_gen;
    app.spawn(
        off_thread(move || run_policy_sspm_from_inputs(&opa, &kyverno, &terraform, &sspm)),
        move |app, _, result| {
            if app.policy_grc.checks.policy_gen != gen_ {
                return;
            }
            match result.and_then(|r| r) {
            Ok(report) => {
                let score = report.posture_score;
                let count = report.findings.len();
                let passed = report.controls_passed;
                let total = report.controls_evaluated;
                app.policy_grc.checks.policy_report = Some(report);
                app.policy_grc.checks.policy_error = None;
                if notify {
                    let tone = if score >= 90 {
                        Tone::Success
                    } else if score >= 60 {
                        Tone::Warning
                    } else {
                        Tone::Danger
                    };
                    app.toast(
                        tone,
                        format!(
                            "Policy & SSPM audit complete: posture {score}/100 ({passed}/{total} controls passed, {}).",
                            ui::count_label(count, "finding", "findings")
                        ),
                    );
                }
            }
            Err(msg) => {
                app.policy_grc.checks.policy_report = None;
                app.policy_grc.checks.policy_error = Some(msg.clone());
                if notify {
                    app.toast(Tone::Danger, format!("Policy & SSPM audit failed: {msg}"));
                }
            }
            }
        },
    );
}

pub(super) fn apply_ace_scenario_preset(app: &mut App, idx: usize) {
    app.policy_grc.checks.ace_scenario_idx = idx;
    app.policy_grc.checks.ace_scenario_open = false;
    match ace_scenario_from_index(idx) {
        AceScenarioKind::RateLimit => {
            app.policy_grc.checks.ace_method_idx = 0; // GET
            app.policy_grc.checks.ace_target_url =
                "http://127.0.0.1:8789/api/v1/catalog".to_string();
            app.policy_grc.checks.ace_max_requests = "15".to_string();
            app.policy_grc.checks.ace_body_template.clear();
        }
        AceScenarioKind::AntiScraping => {
            app.policy_grc.checks.ace_method_idx = 0; // GET
            app.policy_grc.checks.ace_target_url =
                "http://127.0.0.1:8789/api/v1/listings".to_string();
            app.policy_grc.checks.ace_max_requests = "20".to_string();
            app.policy_grc.checks.ace_body_template.clear();
        }
        AceScenarioKind::CredentialLockout => {
            app.policy_grc.checks.ace_method_idx = 1; // POST
            app.policy_grc.checks.ace_target_url =
                "http://127.0.0.1:8789/api/v1/auth/login".to_string();
            app.policy_grc.checks.ace_max_requests = "10".to_string();
            app.policy_grc.checks.ace_body_template =
                r#"{"username":"operator-test","attempt":{{seq}}}"#.to_string();
        }
        AceScenarioKind::BusinessLogicReplay => {
            app.policy_grc.checks.ace_method_idx = 1; // POST
            app.policy_grc.checks.ace_target_url =
                "http://127.0.0.1:8789/api/v1/coupon/redeem".to_string();
            app.policy_grc.checks.ace_max_requests = "8".to_string();
            app.policy_grc.checks.ace_body_template =
                r#"{"nonce":"static-replay-token","seq":{{seq}}}"#.to_string();
        }
    }
}

pub(super) fn run_ace_test_action(app: &mut App) {
    if app.policy_grc.checks.ace_running {
        return;
    }
    let scenario = ace_scenario_from_index(app.policy_grc.checks.ace_scenario_idx);
    let method = ACE_METHODS
        .get(app.policy_grc.checks.ace_method_idx)
        .copied()
        .unwrap_or("GET");
    let config = match build_ace_config(&AceFormDraft {
        scenario,
        target_url: &app.policy_grc.checks.ace_target_url,
        method,
        max_requests_raw: &app.policy_grc.checks.ace_max_requests,
        min_delay_ms_raw: &app.policy_grc.checks.ace_min_delay_ms,
        block_statuses_raw: &app.policy_grc.checks.ace_block_statuses,
        block_markers_raw: &app.policy_grc.checks.ace_block_markers,
        body_template: &app.policy_grc.checks.ace_body_template,
        stop_on_first_block: app.policy_grc.checks.ace_stop_on_first_block,
    }) {
        Ok(cfg) => cfg,
        Err(msg) => {
            app.policy_grc.checks.ace_error = Some(msg.clone());
            app.toast(Tone::Danger, msg);
            return;
        }
    };

    let Some(host) = app.host.clone() else {
        let msg = "Open a workspace before running live scoped ACE verification.".to_string();
        app.policy_grc.checks.ace_error = Some(msg.clone());
        app.toast(Tone::Warning, msg);
        return;
    };

    app.policy_grc.checks.ace_running = true;
    app.policy_grc.checks.ace_error = None;

    let store = host.store.clone();
    let blobs = host.blobs.clone();
    let bus = host.bus.clone();
    let scope = Arc::clone(&host.scope);
    let pacer = Arc::clone(&host.pacer);

    app.spawn(
        async move {
            let policy = scope.lock().await.for_operator();
            let pacer = pacer.lock().await.clone();
            run_abuse_control_test_with_pacer(
                &config,
                &policy,
                &pacer,
                &store,
                Some(&blobs),
                Some(&bus),
            )
            .await
            .map_err(|err| err.to_string())
        },
        |app, _, outcome| {
            app.policy_grc.checks.ace_running = false;
            match outcome {
                Ok(report) => {
                    let effective = report.control_effective;
                    let sent = report.requests_sent;
                    let blocked = report.blocked_count;
                    app.policy_grc.checks.ace_report = Some(report);
                    app.policy_grc.checks.ace_error = None;
                    app.toast(
                        if effective {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                        if effective {
                            format!(
                                "ACE control verified effective ({blocked} of {} blocked).",
                                ui::count_label(sent, "probe", "probes")
                            )
                        } else {
                            format!(
                                "ACE control not observed ({} completed without block).",
                                ui::count_label(sent, "probe", "probes")
                            )
                        },
                    );
                }
                Err(err) => {
                    app.policy_grc.checks.ace_error = Some(err.clone());
                    app.toast(Tone::Danger, format!("ACE verification blocked: {err}"));
                }
            }
        },
    );
}

/// Runs `work` on a blocking thread: the engines are CPU work the UI thread must not wait for.
pub(super) async fn off_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, String> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| format!("The check stopped: {e}"))
}

/// What the drift diff, the TPRM drafter and the maturity scorecard made of their inputs. A
/// tool whose input is empty has no entry: no result and no error.
pub(super) struct ComplianceRun {
    drift: Option<Result<(ControlDriftReport, ComplianceSnapshot), String>>,
    tprm: Option<Result<TprmQuestionnaireReport, String>>,
    maturity: Option<Result<MaturityScorecard, String>>,
}

/// An input as the engines and the reports built from them may hold it: parsed, then masked in
/// safe mode. `invalid` begins the message for text that does not parse.
pub(super) fn safe_input<T: serde::Serialize + serde::de::DeserializeOwned>(
    text: &str,
    invalid: &str,
) -> Result<T, String> {
    let parsed: T = serde_json::from_str(text).map_err(|err| format!("{invalid}: {err}"))?;
    SecretScanner::new()
        .redact_safe_strings(&parsed)
        .map(|(safe, _)| safe)
        .map_err(|err| format!("{invalid}: {err}"))
}

/// Runs the three compliance engines on their inputs.
pub(super) fn compute_compliance(drift: &str, tprm: &str, maturity: &str) -> ComplianceRun {
    let read = |text: &str| (!text.trim().is_empty()).then_some(());
    ComplianceRun {
        drift: read(drift).map(|()| {
            input_checked(drift, "Snapshot pair").and_then(|text| {
                let pair: DriftPairInput = safe_input(text, "Invalid snapshot pair JSON")?;
                let report = diff_compliance_snapshots(&pair.baseline, &pair.current)
                    .map_err(|e| e.to_string())?;
                Ok((report, pair.current))
            })
        }),
        tprm: read(tprm).map(|()| {
            input_checked(tprm, "Questionnaire").and_then(|text| {
                let bundle: TprmBundleInput = safe_input(text, "Invalid questionnaire JSON")?;
                draft_tprm_questionnaire(&bundle.questions, &bundle.evidence)
                    .map_err(|e| e.to_string())
            })
        }),
        maturity: read(maturity).map(|()| {
            input_checked(maturity, "Scorecard").and_then(|text| {
                let input: MaturityScorecardInput = safe_input(text, "Invalid scorecard JSON")?;
                compute_maturity_scorecard(&input).map_err(|e| e.to_string())
            })
        }),
    }
}

impl Checks {
    /// Takes a finished run in, dropping each stale result whose input failed. Returns how many
    /// inputs failed.
    pub(super) fn apply_compliance(&mut self, run: ComplianceRun) -> usize {
        let mut errors = 0usize;
        match run.drift {
            None => {
                self.drift_report = None;
                self.drift_current_snapshot = None;
                self.drift_error = None;
            }
            Some(Ok((report, current))) => {
                self.drift_report = Some(report);
                self.drift_current_snapshot = Some(current);
                self.drift_error = None;
            }
            Some(Err(err)) => {
                errors += 1;
                self.drift_report = None;
                self.drift_current_snapshot = None;
                self.drift_error = Some(err);
            }
        }
        match run.tprm {
            None => {
                self.tprm_report = None;
                self.tprm_error = None;
            }
            Some(Ok(report)) => {
                self.tprm_report = Some(report);
                self.tprm_error = None;
            }
            Some(Err(err)) => {
                errors += 1;
                self.tprm_report = None;
                self.tprm_error = Some(err);
            }
        }
        match run.maturity {
            None => {
                self.maturity_scorecard = None;
                self.maturity_error = None;
            }
            Some(Ok(card)) => {
                self.maturity_scorecard = Some(card);
                self.maturity_error = None;
            }
            Some(Err(err)) => {
                errors += 1;
                self.maturity_scorecard = None;
                self.maturity_error = Some(err);
            }
        }
        errors
    }
}

/// The most text a tool reads from its input: a paste past it is refused, not parsed.
pub(super) const MAX_INPUT_BYTES: usize = 1 << 20;

/// `text`, or why it is too long to read.
pub(super) fn input_checked<'a>(text: &'a str, name: &str) -> Result<&'a str, String> {
    if text.len() > MAX_INPUT_BYTES {
        Err(format!(
            "{name} input is longer than {} KiB.",
            MAX_INPUT_BYTES / 1024
        ))
    } else {
        Ok(text)
    }
}

pub(super) fn run_compliance_maturity_action(app: &mut App, notify: bool) {
    let c = &mut app.policy_grc.checks;
    c.compliance_gen += 1;
    let (gen_, drift, tprm, maturity) = (
        c.compliance_gen,
        c.drift_input.clone(),
        c.tprm_input.clone(),
        c.maturity_input.clone(),
    );
    app.spawn(
        off_thread(move || compute_compliance(&drift, &tprm, &maturity)),
        move |app, _, run| {
            let Ok(run) = run else {
                return;
            };
            if app.policy_grc.checks.compliance_gen != gen_ {
                return;
            }
            let errors = app.policy_grc.checks.apply_compliance(run);
            if app.policy_grc.checks.export_format == ExportFormat::BoardReportHtml {
                render_active_export(app, false);
            }
            if !notify {
                return;
            }
            if errors == 0 {
                let c = &app.policy_grc.checks;
                let regressions = c.drift_report.as_ref().map_or(0, |r| r.regressions.len());
                let gaps = c
                    .maturity_scorecard
                    .as_ref()
                    .map_or(0, |s| s.gap_recommendations.len());
                app.toast(
                    if regressions > 0 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    format!(
                        "Drift, vendors and maturity refreshed: {}, {}.",
                        ui::count_label(regressions, "control regression", "control regressions"),
                        ui::count_label(gaps, "maturity gap", "maturity gaps")
                    ),
                );
            } else {
                app.toast(
                    Tone::Danger,
                    format!(
                        "Drift, vendors and maturity completed with {}.",
                        ui::count_label(errors, "input error", "input errors")
                    ),
                );
            }
        },
    );
}

pub(super) fn run_attestation_export_action(app: &mut App, notify: bool) {
    if app.policy_grc.checks.attestation_input.trim().is_empty() {
        let c = &mut app.policy_grc.checks;
        c.attestation = None;
        c.attestation_error = None;
        c.export_preview = None;
        c.export_error = None;
        return;
    }
    if let Err(msg) = input_checked(&app.policy_grc.checks.attestation_input, "Attestation") {
        let c = &mut app.policy_grc.checks;
        c.attestation = None;
        c.attestation_error = Some(msg);
        c.export_preview = None;
        return;
    }
    let text = app.policy_grc.checks.attestation_input.clone();
    app.policy_grc.checks.attest_gen += 1;
    let gen_ = app.policy_grc.checks.attest_gen;
    app.spawn(
        off_thread(move || {
            let parsed: RetestAttestationInput =
                safe_input(&text, "Invalid RetestAttestationInput JSON")?;
            build_retest_attestation(&parsed).map_err(|err| err.to_string())
        }),
        move |app, _, built| {
            if app.policy_grc.checks.attest_gen != gen_ {
                return;
            }
            match built.and_then(|b| b) {
                Ok(att) => {
                    app.policy_grc.checks.attestation = Some(att);
                    app.policy_grc.checks.attestation_error = None;
                    render_active_export(app, notify);
                }
                Err(msg) => {
                    let c = &mut app.policy_grc.checks;
                    c.attestation = None;
                    c.attestation_error = Some(msg.clone());
                    c.export_preview = None;
                    if notify {
                        let words = if msg.starts_with("Invalid") {
                            msg
                        } else {
                            format!("Retest attestation failed: {msg}")
                        };
                        app.toast(Tone::Danger, words);
                    }
                }
            }
        },
    );
}

pub(super) fn render_active_export(app: &mut App, notify: bool) {
    let c = &mut app.policy_grc.checks;
    c.render_gen += 1;
    let (gen_, format) = (c.render_gen, c.export_format);
    let (att, snap, card, tprm) = (
        c.attestation.clone(),
        c.drift_current_snapshot.clone(),
        c.maturity_scorecard.clone(),
        c.tprm_report.clone(),
    );
    let redactions = att.as_ref().map_or(0, |a| a.redaction_count);
    app.spawn(
        off_thread(move || match format {
            ExportFormat::AttestationMarkdown => match &att {
                Some(att) => render_retest_attestation_markdown(att).map_err(|e| e.to_string()),
                None => Err("Build a valid RetestAttestation first.".to_string()),
            },
            ExportFormat::AttestationHtml => match &att {
                Some(att) => render_retest_attestation_html(att).map_err(|e| e.to_string()),
                None => Err("Build a valid RetestAttestation first.".to_string()),
            },
            ExportFormat::BoardReportHtml => match (&snap, &card, &tprm) {
                (Some(snap), Some(card), Some(tprm)) => {
                    render_grc_board_report_html(snap, card, tprm).map_err(|e| e.to_string())
                }
                _ => Err(
                    "Run Compliance & Maturity first so snapshot, scorecard, and TPRM data are ready."
                        .to_string(),
                ),
            },
        }),
        move |app, _, rendered| {
            if app.policy_grc.checks.render_gen != gen_ {
                return;
            }
            match rendered.and_then(|r| r) {
                Ok(content) => {
                    app.policy_grc.checks.export_preview = Some(content);
                    app.policy_grc.checks.export_error = None;
                    if notify {
                        app.toast(
                            Tone::Success,
                            format!(
                                "Generated {} ({} scrubbed).",
                                format.title(),
                                ui::count_label(redactions, "redaction", "redactions")
                            ),
                        );
                    }
                }
                Err(msg) => {
                    app.policy_grc.checks.export_preview = None;
                    app.policy_grc.checks.export_error = Some(msg.clone());
                    if notify {
                        app.toast(Tone::Danger, format!("Export render failed: {msg}"));
                    }
                }
            }
        },
    );
}

// ---- UTF-8 Safe Formatting & Visual Helpers -----------------------------------------------

/// Loads the vulnerable or the hardened demo inputs into the policy audit and runs it.
pub(super) fn load_policy_samples(app: &mut App, hardened: bool) {
    let c = &mut app.policy_grc.checks;
    c.opa_input = sample_opa_rego(hardened);
    c.kyverno_input = sample_kyverno_yaml(hardened);
    c.terraform_input = sample_terraform_hcl(hardened);
    c.sspm_input = sample_sspm_snapshots_json(hardened);
    run_policy_sspm_action(app, true);
}
