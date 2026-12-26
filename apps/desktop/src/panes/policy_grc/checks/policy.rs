//! Policy and SSPM audit tool.

use super::*;

/// The audit's header tools: the findings' search and domain, the samples and Audit.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    mut tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.policy_grc.checks;
    if st
        .policy_report
        .as_ref()
        .is_some_and(|r| !r.findings.is_empty())
    {
        tools = tools
            .search(
                "policy-grc-findings-search",
                "Filter findings",
                &st.findings_query,
                |s: &mut App, v| {
                    s.policy_grc.checks.findings_query = v;
                    s.policy_grc.checks.policy_sel = 0;
                },
            )
            .filter(
                "policy-grc-domain",
                usize::from(st.domain_filter != DomainFilter::All),
                |s: &mut App, on| {
                    s.policy_grc.filters_open = on;
                    s.policy_grc.checks.domain_filter_open = false;
                },
                app.policy_grc.filters_open.then(|| domain_panel(app, cx)),
            );
    }
    tools
        .more(
            MenuOption::new("Load demo data, vulnerable")
                .on_press(|s: &mut App, _| load_policy_samples(s, false)),
        )
        .more(
            MenuOption::new("Load demo data, hardened")
                .on_press(|s: &mut App, _| load_policy_samples(s, true)),
        )
        .primary(
            "policy-grc-audit-run",
            "Audit",
            Some(Builtin::Play),
            false,
            |s: &mut App, _| run_policy_sspm_action(s, true),
        )
}

fn domain_panel(app: &App, cx: &Cx) -> El<App> {
    let st = &app.policy_grc.checks;
    let select = ui::select("policy-grc-domain-filter", "Domain")
        .options(DOMAIN_FILTER_LABELS)
        .selected(Some(st.domain_filter.index()))
        .open(st.domain_filter_open)
        .on_open(|s: &mut App, open| s.policy_grc.checks.domain_filter_open = open)
        .on_choose(|s, idx| {
            s.policy_grc.checks.domain_filter = DomainFilter::from_index(idx);
            s.policy_grc.checks.policy_sel = 0;
        })
        .build(cx);
    ui::popover_panel("policy-grc-domain-panel", "policy-grc-domain", "Filter")
        .width(300.0)
        .child(ui::form::field(
            cx,
            "policy-grc-domain-field",
            "Domain",
            select.w_full(),
        ))
        .on_reset(st.domain_filter != DomainFilter::All, |s: &mut App, _| {
            s.policy_grc.checks.domain_filter = DomainFilter::All;
            s.policy_grc.checks.policy_sel = 0;
        })
        .on_close(|s: &mut App, _| s.policy_grc.filters_open = false)
        .build(cx)
}

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.policy_grc.checks;

    let kind_select = ui::select("policy-grc-input-kind", "Artifact")
        .options(POLICY_INPUT_LABELS)
        .selected(Some(st.policy_input_kind.index()))
        .open(st.policy_input_open)
        .on_open(|s: &mut App, open| s.policy_grc.checks.policy_input_open = open)
        .on_choose(|s, idx| {
            s.policy_grc.checks.policy_input_kind = PolicyInputKind::from_index(idx)
        })
        .max_w(180.0)
        .build(cx);
    let bar = ui::part::title_strip(
        t,
        "policy-grc-policy-bar",
        Some("Input"),
        None,
        None,
        [kind_select],
    );

    let (editor_key, editor_label, editor_value, editor_lang) = match st.policy_input_kind {
        PolicyInputKind::OpaRego => (
            "policy-grc-editor-opa",
            "OPA Rego policy",
            &st.opa_input,
            "rego",
        ),
        PolicyInputKind::KyvernoYaml => (
            "policy-grc-editor-kyverno",
            "Kyverno admission YAML",
            &st.kyverno_input,
            "yaml",
        ),
        PolicyInputKind::TerraformHcl => (
            "policy-grc-editor-terraform",
            "Terraform HCL and IAM",
            &st.terraform_input,
            "hcl",
        ),
        PolicyInputKind::SspmJson => (
            "policy-grc-editor-sspm",
            "SSPM and device-trust snapshots JSON",
            &st.sspm_input,
            "json",
        ),
    };
    let active_kind = st.policy_input_kind;
    let editor = CodeEditor::new(editor_key, editor_label, editor_value.as_str())
        .language(editor_lang)
        .on_change(move |s: &mut App, _, v| match active_kind {
            PolicyInputKind::OpaRego => s.policy_grc.checks.opa_input = v,
            PolicyInputKind::KyvernoYaml => s.policy_grc.checks.kyverno_input = v,
            PolicyInputKind::TerraformHcl => s.policy_grc.checks.terraform_input = v,
            PolicyInputKind::SspmJson => s.policy_grc.checks.sspm_input = v,
        });
    let input = region(
        "policy-grc-policy-left",
        t,
        bar,
        [
            paste_in_note(
                cx,
                "policy-grc-policy-paste-note",
                "Paste-in: audits the text below, not this workspace.",
            ),
            ui::code_editor(cx, "policy-grc-policy-editor", editor),
        ],
    );

    let rw = st.splits.result_w(width);
    let receipt = st.policy_report.as_ref().map(|r| r.receipt_blake3.clone());
    let trailing = vec![copy_button(
        cx,
        "policy-grc-copy-receipt",
        "Copy BLAKE3 receipt",
        receipt,
        "Copied the policy and SSPM receipt.",
    )];
    let mut scroll = result_scroll(cx, "policy-grc-policy-right-scroll");
    if let Some(err) = &st.policy_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-policy-error",
            err,
            |s: &mut App, _| run_policy_sspm_action(s, true),
        ));
    }
    match &st.policy_report {
        Some(report) => {
            let score_tone = if report.posture_score >= 90 {
                Tone::Success
            } else if report.posture_score >= 60 {
                Tone::Warning
            } else {
                Tone::Danger
            };
            let crit = report.count_by_severity(PolicySeverity::Critical);
            let high = report.count_by_severity(PolicySeverity::High);
            let verified = report.verify_receipt();
            scroll = scroll.child(summary(
                cx,
                "policy-grc-policy-metrics",
                [
                    (
                        "Posture",
                        format!("{} of 100", report.posture_score),
                        score_tone,
                    ),
                    (
                        "Controls passed",
                        format!(
                            "{} of {}",
                            report.controls_passed, report.controls_evaluated
                        ),
                        if report.controls_failed == 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    (
                        "Critical and high",
                        (crit + high).to_string(),
                        if crit + high > 0 {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ),
                    (
                        "Artifacts",
                        report.artifacts_audited.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        "Tenants",
                        report.snapshots_audited.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        if verified {
                            "Receipt, verified"
                        } else {
                            "Receipt, failed verification"
                        },
                        report.receipt_blake3.clone(),
                        if verified {
                            Tone::Neutral
                        } else {
                            Tone::Danger
                        },
                    ),
                ],
            ));

            if report.findings.is_empty() {
                scroll = scroll.child(note(
                    cx,
                    "policy-grc-policy-clean",
                    &format!(
                        "Every policy-as-code, SSPM and device-trust control passed, posture {} of 100.",
                        report.posture_score
                    ),
                    None,
                ));
            } else {
                let filtered =
                    filter_policy_findings(&report.findings, st.domain_filter, &st.findings_query);
                if filtered.is_empty() {
                    scroll = scroll.child(note(
                        cx,
                        "policy-grc-findings-none",
                        "No finding matches the domain or the filter.",
                        None,
                    ));
                } else {
                    let sel = st.policy_sel.min(filtered.len() - 1);
                    let lines = filtered
                        .iter()
                        .enumerate()
                        .map(|(idx, f)| {
                            let loc = match f.line {
                                Some(ln) => format!("{}:{ln}", f.resource),
                                None => f.resource.clone(),
                            };
                            grid::Line::new(
                                format!("policy-grc-finding-{idx}"),
                                vec![
                                    grid::words(
                                        &ink,
                                        policy_severity_label(f.severity),
                                        tone_ink(t, policy_severity_tone(f.severity)),
                                    ),
                                    grid::mono(&ink, f.control_id.as_str(), ink.body),
                                    grid::words(&ink, audit_domain_label(f.domain), ink.body),
                                    grid::words(&ink, f.title.replace('`', ""), ink.body),
                                    grid::mono(&ink, loc, ink.body),
                                ],
                            )
                            .chosen(idx == sel, move |s: &mut App| {
                                s.policy_grc.checks.policy_sel = idx
                            })
                        })
                        .collect();
                    scroll = scroll.child(
                        grid::Table::new(
                            &grid::Ink::of(cx.theme()),
                            &[
                                grid::Col::text("Severity", 96.0),
                                grid::Col::text("Control", 120.0).drops(2),
                                grid::Col::text("Domain", 112.0).drops(1),
                                grid::Col::fill("Finding", 160.0),
                                grid::Col::text("Resource", 160.0).drops(3),
                            ],
                        )
                        .fit(rw)
                        .block("policy-grc-findings", lines),
                    );
                    if report.findings_truncated {
                        scroll = scroll.child(note(
                            cx,
                            "policy-grc-findings-truncated",
                            &format!(
                                "The audit stopped listing findings at {MAX_POLICY_FINDINGS}."
                            ),
                            None,
                        ));
                    }
                    if let Some(f) = filtered.get(sel) {
                        let refs = f.compliance_refs.join(", ");
                        scroll = scroll.child(detail(
                            cx,
                            "policy-grc-finding-detail",
                            &f.title.replace('`', ""),
                            &[
                                ("Evidence", &f.evidence.replace('`', "")),
                                ("Remediation", &f.remediation.replace('`', "")),
                                ("References", &refs),
                            ],
                        ));
                    }
                }
            }
        }
        None if st.policy_error.is_none() => {
            scroll = scroll.child(ui::empty_state(
                cx,
                "policy-grc-policy-empty",
                "No audit yet",
                Some(
                    "Paste OPA Rego, Kyverno YAML, Terraform or SSPM JSON on the left and press Audit to score the posture. Or try the demo data.",
                ),
                Some(
                    ui::button(cx, "policy-grc-policy-demo", "Load demo data", Kind::Quiet)
                        .on_press(|s: &mut App, _| load_policy_samples(s, false))
                        .build(cx),
                ),
            ));
        }
        None => {}
    }
    let result = result_region(cx, "policy-grc-policy-right", "Findings", trailing, scroll);
    tool(app, cx, "policy-grc-policy-body", width, input, result)
}

// ---- Tab 2: Abuse Control (ACE) -----------------------------------------------------------
