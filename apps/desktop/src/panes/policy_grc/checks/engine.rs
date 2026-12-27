//! What the tools run: the audit, the abuse-control test and the compliance engines.

use super::*;
use protect::SecretScanner;

/// What a check says went wrong. It is kept as keys and worded when shown: `to_string` answers
/// in the window's language on the UI thread.
#[derive(Debug, Clone)]
pub(super) enum Said {
    Key(&'static str, Vec<(&'static str, String)>),
    /// The input of this name (a key) is longer than a tool reads.
    TooLong(&'static str),
    /// What another part of the program said.
    Other(String),
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Key(key, args) => {
                let args: Vec<(&str, &dyn std::fmt::Display)> = args
                    .iter()
                    .map(|(name, value)| (*name, value as &dyn std::fmt::Display))
                    .collect();
                f.write_str(&crate::i18n::format(key, &args))
            }
            Self::TooLong(name) => f.write_str(&crate::i18n::format(
                "policy.err.too_long",
                &[
                    ("name", &crate::i18n::text(name)),
                    ("kib", &(MAX_INPUT_BYTES / 1024)),
                ],
            )),
            Self::Other(words) => f.write_str(words),
        }
    }
}

impl std::error::Error for Said {}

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
pub(super) fn parse_ace_block_statuses(raw: &str) -> Result<Vec<u16>, Said> {
    let mut out = Vec::new();
    for tok in raw.split([',', ';', ' ', '\n', '\t']) {
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            continue;
        }
        let code = trimmed.parse::<u16>().map_err(|_| {
            Said::Key(
                "policy.err.status_invalid",
                vec![("code", trimmed.to_string())],
            )
        })?;
        if !(100..=599).contains(&code) {
            return Err(Said::Key(
                "policy.err.status_range",
                vec![("code", code.to_string())],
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
pub(super) fn build_ace_config(draft: &AceFormDraft<'_>) -> Result<AceConfig, Said> {
    let target_url = draft.target_url.trim();
    if target_url.is_empty() {
        return Err(Said::Key("policy.err.no_target", Vec::new()));
    }
    let method = draft.method.trim().to_ascii_uppercase();
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_alphabetic()) {
        return Err(Said::Key("policy.err.bad_method", Vec::new()));
    }
    let requests_cap = || vec![("max", MAX_ACE_REQUESTS.to_string())];
    let max_requests = draft
        .max_requests_raw
        .trim()
        .parse::<usize>()
        .map_err(|_| Said::Key("policy.err.requests_integer", requests_cap()))?;
    if max_requests == 0 || max_requests > MAX_ACE_REQUESTS {
        let mut args = requests_cap();
        args.push(("got", max_requests.to_string()));
        return Err(Said::Key("policy.err.requests_range", args));
    }
    let delay_cap = || vec![("max", MAX_ACE_DELAY_MS.to_string())];
    let min_delay_ms = if draft.min_delay_ms_raw.trim().is_empty() {
        0
    } else {
        draft
            .min_delay_ms_raw
            .trim()
            .parse::<u64>()
            .map_err(|_| Said::Key("policy.err.delay_integer", delay_cap()))?
    };
    if min_delay_ms > MAX_ACE_DELAY_MS {
        let mut args = delay_cap();
        args.push(("got", min_delay_ms.to_string()));
        return Err(Said::Key("policy.err.delay_range", args));
    }
    let block_statuses = parse_ace_block_statuses(draft.block_statuses_raw)?;
    let block_body_markers = parse_ace_block_markers(draft.block_markers_raw);
    if block_statuses.is_empty() && block_body_markers.is_empty() {
        return Err(Said::Key("policy.err.no_block_sign", Vec::new()));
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
) -> Result<PolicySspmReport, Said> {
    for (name, text) in [
        ("policy.input.rego", opa_rego),
        ("policy.input.kyverno", kyverno_yaml),
        ("policy.input.terraform", terraform_hcl),
        ("policy.input.sspm", sspm_json),
    ] {
        input_checked(text, name)?;
    }
    let snapshots: Vec<SspmSnapshot> = if sspm_json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(sspm_json)
            .map_err(|err| Said::Key("policy.err.sspm_json", vec![("e", err.to_string())]))?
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
    audit_policy_and_sspm(&artifacts, &snapshots).map_err(|err| Said::Other(err.to_string()))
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
                        let findings =
                            app.plural("policy.audit.findings", count as f64, &[("count", &count)]);
                        app.toast(
                            tone,
                            app.format(
                                "policy.audit.complete",
                                &[
                                    ("score", &score),
                                    ("passed", &passed),
                                    ("total", &total),
                                    ("findings", &findings),
                                ],
                            ),
                        );
                    }
                }
                Err(msg) => {
                    app.policy_grc.checks.policy_report = None;
                    app.policy_grc.checks.policy_error = Some(msg.clone());
                    if notify {
                        app.toast(
                            Tone::Danger,
                            app.format("policy.audit.failed", &[("e", &msg)]),
                        );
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
            app.toast(Tone::Danger, msg.to_string());
            app.policy_grc.checks.ace_error = Some(msg);
            return;
        }
    };

    let Some(host) = app.host.clone() else {
        let msg = Said::Key("policy.err.ace_no_workspace", Vec::new());
        app.toast(Tone::Warning, msg.to_string());
        app.policy_grc.checks.ace_error = Some(msg);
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
            .map_err(|err| Said::Other(err.to_string()))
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
                    let probes =
                        app.plural("policy.ace.probe_count", sent as f64, &[("count", &sent)]);
                    let (tone, words) = if effective {
                        (
                            Tone::Success,
                            app.format(
                                "policy.ace.effective",
                                &[("blocked", &blocked), ("probes", &probes)],
                            ),
                        )
                    } else {
                        (
                            Tone::Warning,
                            app.format("policy.ace.not_observed", &[("probes", &probes)]),
                        )
                    };
                    app.toast(tone, words);
                }
                Err(err) => {
                    app.toast(
                        Tone::Danger,
                        app.format("policy.ace.blocked_toast", &[("e", &err)]),
                    );
                    app.policy_grc.checks.ace_error = Some(err);
                }
            }
        },
    );
}

/// Runs `work` on a blocking thread: the engines are CPU work the UI thread must not wait for.
pub(super) async fn off_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Said> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|e| Said::Key("policy.err.check_stopped", vec![("e", e.to_string())]))
}

/// What the drift diff, the TPRM drafter and the maturity scorecard made of their inputs. A
/// tool whose input is empty has no entry: no result and no error.
pub(super) struct ComplianceRun {
    drift: Option<Result<(ControlDriftReport, ComplianceSnapshot), Said>>,
    tprm: Option<Result<TprmQuestionnaireReport, Said>>,
    maturity: Option<Result<MaturityScorecard, Said>>,
}

/// An input as the engines and the reports built from them may hold it: parsed, then masked in
/// safe mode. `invalid` is the key of the message for text that does not parse, `{e}` its cause.
pub(super) fn safe_input<T: serde::Serialize + serde::de::DeserializeOwned>(
    text: &str,
    invalid: &'static str,
) -> Result<T, Said> {
    let said = |e: String| Said::Key(invalid, vec![("e", e)]);
    let parsed: T = serde_json::from_str(text).map_err(|err| said(err.to_string()))?;
    SecretScanner::new()
        .redact_safe_strings(&parsed)
        .map(|(safe, _)| safe)
        .map_err(|err| said(err.to_string()))
}

/// Runs the three compliance engines on their inputs.
pub(super) fn compute_compliance(drift: &str, tprm: &str, maturity: &str) -> ComplianceRun {
    let read = |text: &str| (!text.trim().is_empty()).then_some(());
    ComplianceRun {
        drift: read(drift).map(|()| {
            input_checked(drift, "policy.input.pair").and_then(|text| {
                let pair: DriftPairInput = safe_input(text, "policy.err.pair_json")?;
                let report = diff_compliance_snapshots(&pair.baseline, &pair.current)
                    .map_err(|e| Said::Other(e.to_string()))?;
                Ok((report, pair.current))
            })
        }),
        tprm: read(tprm).map(|()| {
            input_checked(tprm, "policy.input.questionnaire").and_then(|text| {
                let bundle: TprmBundleInput = safe_input(text, "policy.err.questionnaire_json")?;
                draft_tprm_questionnaire(&bundle.questions, &bundle.evidence)
                    .map_err(|e| Said::Other(e.to_string()))
            })
        }),
        maturity: read(maturity).map(|()| {
            input_checked(maturity, "policy.input.scorecard").and_then(|text| {
                let input: MaturityScorecardInput = safe_input(text, "policy.err.scorecard_json")?;
                compute_maturity_scorecard(&input).map_err(|e| Said::Other(e.to_string()))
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
pub(super) fn input_checked<'a>(text: &'a str, name: &'static str) -> Result<&'a str, Said> {
    if text.len() > MAX_INPUT_BYTES {
        Err(Said::TooLong(name))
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
                let regressed = app.plural(
                    "policy.cm.regressions_count",
                    regressions as f64,
                    &[("count", &regressions)],
                );
                let gaps = app.plural("policy.cm.gaps_count", gaps as f64, &[("count", &gaps)]);
                app.toast(
                    if regressions > 0 {
                        Tone::Warning
                    } else {
                        Tone::Success
                    },
                    app.format(
                        "policy.cm.refreshed",
                        &[("regressions", &regressed), ("gaps", &gaps)],
                    ),
                );
            } else {
                let errors = app.plural(
                    "policy.cm.input_errors",
                    errors as f64,
                    &[("count", &errors)],
                );
                app.toast(
                    Tone::Danger,
                    app.format("policy.cm.with_errors", &[("errors", &errors)]),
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
    if let Err(msg) = input_checked(
        &app.policy_grc.checks.attestation_input,
        "policy.input.attestation",
    ) {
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
            let parsed: RetestAttestationInput = safe_input(&text, "policy.err.attestation_json")?;
            build_retest_attestation(&parsed).map_err(|err| Said::Other(err.to_string()))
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
                    if notify {
                        let words = if matches!(msg, Said::Key("policy.err.attestation_json", _)) {
                            msg.to_string()
                        } else {
                            app.format("policy.attest.failed", &[("e", &msg)])
                        };
                        app.toast(Tone::Danger, words);
                    }
                    let c = &mut app.policy_grc.checks;
                    c.attestation = None;
                    c.attestation_error = Some(msg);
                    c.export_preview = None;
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
                Some(att) => {
                    render_retest_attestation_markdown(att).map_err(|e| Said::Other(e.to_string()))
                }
                None => Err(Said::Key("policy.err.build_attestation", Vec::new())),
            },
            ExportFormat::AttestationHtml => match &att {
                Some(att) => {
                    render_retest_attestation_html(att).map_err(|e| Said::Other(e.to_string()))
                }
                None => Err(Said::Key("policy.err.build_attestation", Vec::new())),
            },
            ExportFormat::BoardReportHtml => match (&snap, &card, &tprm) {
                (Some(snap), Some(card), Some(tprm)) => {
                    render_grc_board_report_html(snap, card, tprm)
                        .map_err(|e| Said::Other(e.to_string()))
                }
                _ => Err(Said::Key("policy.err.run_compliance_first", Vec::new())),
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
                        let scrubbed = app.plural(
                            "policy.attest.redaction_count",
                            redactions as f64,
                            &[("count", &redactions)],
                        );
                        let title = app.text(format.title_key());
                        app.toast(
                            Tone::Success,
                            app.format(
                                "policy.attest.generated",
                                &[("title", &title), ("redactions", &scrubbed)],
                            ),
                        );
                    }
                }
                Err(msg) => {
                    if notify {
                        app.toast(
                            Tone::Danger,
                            app.format("policy.attest.render_failed", &[("e", &msg)]),
                        );
                    }
                    app.policy_grc.checks.export_preview = None;
                    app.policy_grc.checks.export_error = Some(msg);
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
