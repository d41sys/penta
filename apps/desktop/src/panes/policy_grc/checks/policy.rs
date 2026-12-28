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
                cx.text("policy.audit.filter_findings"),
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
            MenuOption::new(cx.text("policy.audit.demo_vulnerable"))
                .on_press(|s: &mut App, _| load_policy_samples(s, false)),
        )
        .more(
            MenuOption::new(cx.text("policy.audit.demo_hardened"))
                .on_press(|s: &mut App, _| load_policy_samples(s, true)),
        )
        .primary(
            "policy-grc-audit-run",
            cx.text("policy.audit.run"),
            Some(Builtin::Play),
            false,
            |s: &mut App, _| run_policy_sspm_action(s, true),
        )
}

fn domain_panel(app: &App, cx: &Cx) -> El<App> {
    let st = &app.policy_grc.checks;
    let select = ui::select("policy-grc-domain-filter", cx.text("policy.audit.domain"))
        .options(DOMAIN_FILTER_KEYS.map(|key| cx.text(key)))
        .selected(Some(st.domain_filter.index()))
        .open(st.domain_filter_open)
        .on_open(|s: &mut App, open| s.policy_grc.checks.domain_filter_open = open)
        .on_choose(|s, idx| {
            s.policy_grc.checks.domain_filter = DomainFilter::from_index(idx);
            s.policy_grc.checks.policy_sel = 0;
        })
        .build(cx);
    ui::popover_panel(
        "policy-grc-domain-panel",
        "policy-grc-domain",
        cx.text("ui.filter"),
    )
    .width(300.0)
    .child(ui::form::field(
        cx,
        "policy-grc-domain-field",
        cx.text("policy.audit.domain"),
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

    let kind_select = ui::select("policy-grc-input-kind", cx.text("policy.audit.artifact"))
        .options(POLICY_INPUT_KEYS.map(|key| cx.text(key)))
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
        Some(cx.text("policy.checks.input")),
        None,
        None,
        [kind_select],
    );

    let (editor_key, editor_label, editor_value, editor_lang) = match st.policy_input_kind {
        PolicyInputKind::OpaRego => (
            "policy-grc-editor-opa",
            cx.text("policy.audit.rego_editor"),
            &st.opa_input,
            "rego",
        ),
        PolicyInputKind::KyvernoYaml => (
            "policy-grc-editor-kyverno",
            cx.text("policy.audit.kyverno_editor"),
            &st.kyverno_input,
            "yaml",
        ),
        PolicyInputKind::TerraformHcl => (
            "policy-grc-editor-terraform",
            cx.text("policy.audit.terraform_editor"),
            &st.terraform_input,
            "hcl",
        ),
        PolicyInputKind::SspmJson => (
            "policy-grc-editor-sspm",
            cx.text("policy.audit.sspm_editor"),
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
                cx.text("policy.audit.paste_note"),
            ),
            ui::code_editor(cx, "policy-grc-policy-editor", editor),
        ],
    );

    let rw = st.splits.result_w(width);
    let receipt = st.policy_report.as_ref().map(|r| r.receipt_blake3.clone());
    let trailing = vec![copy_button(
        cx,
        "policy-grc-copy-receipt",
        cx.text("policy.checks.copy_receipt"),
        receipt,
        "policy.audit.receipt_copied",
    )];
    let mut scroll = result_scroll(cx, "policy-grc-policy-right-scroll");
    if let Some(err) = &st.policy_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-policy-error",
            &err.to_string(),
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
                        cx.text("policy.audit.posture"),
                        cx.format(
                            "policy.checks.of",
                            &[("n", &report.posture_score), ("total", &100)],
                        ),
                        score_tone,
                    ),
                    (
                        cx.text("policy.audit.controls_passed"),
                        cx.format(
                            "policy.checks.of",
                            &[
                                ("n", &report.controls_passed),
                                ("total", &report.controls_evaluated),
                            ],
                        ),
                        if report.controls_failed == 0 {
                            Tone::Success
                        } else {
                            Tone::Warning
                        },
                    ),
                    (
                        cx.text("policy.audit.critical_high"),
                        (crit + high).to_string(),
                        if crit + high > 0 {
                            Tone::Danger
                        } else {
                            Tone::Success
                        },
                    ),
                    (
                        cx.text("policy.audit.artifacts"),
                        report.artifacts_audited.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        cx.text("policy.audit.tenants"),
                        report.snapshots_audited.to_string(),
                        Tone::Neutral,
                    ),
                    (
                        cx.text(if verified {
                            "policy.audit.receipt_verified"
                        } else {
                            "policy.audit.receipt_bad"
                        }),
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
                    &cx.format("policy.audit.clean", &[("score", &report.posture_score)]),
                    None,
                ));
            } else {
                let filtered =
                    filter_policy_findings(&report.findings, st.domain_filter, &st.findings_query);
                if filtered.is_empty() {
                    scroll = scroll.child(note(
                        cx,
                        "policy-grc-findings-none",
                        cx.text("policy.audit.none_match"),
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
                                        cx.text(policy_severity_key(f.severity)),
                                        tone_ink(t, policy_severity_tone(f.severity)),
                                    ),
                                    grid::mono(&ink, f.control_id.as_str(), ink.body),
                                    grid::words(
                                        &ink,
                                        cx.text(audit_domain_key(f.domain)),
                                        ink.body,
                                    ),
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
                                grid::Col::text(cx.text("policy.col.severity"), 104.0),
                                grid::Col::text(cx.text("policy.col.control"), 120.0).drops(2),
                                grid::Col::text(cx.text("policy.audit.domain"), 112.0).drops(1),
                                grid::Col::fill(cx.text("policy.col.finding"), 160.0),
                                grid::Col::text(cx.text("policy.col.resource"), 160.0).drops(3),
                            ],
                        )
                        .fit(rw)
                        .block("policy-grc-findings", lines),
                    );
                    if report.findings_truncated {
                        scroll = scroll.child(note(
                            cx,
                            "policy-grc-findings-truncated",
                            &cx.format("policy.audit.truncated", &[("max", &MAX_POLICY_FINDINGS)]),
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
                                (cx.text("policy.tab.evidence"), &f.evidence.replace('`', "")),
                                (
                                    cx.text("policy.col.remediation"),
                                    &f.remediation.replace('`', ""),
                                ),
                                (cx.text("policy.col.references"), &refs),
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
                cx.text("policy.audit.empty"),
                Some(cx.text("policy.audit.empty_body")),
                Some(
                    ui::button(
                        cx,
                        "policy-grc-policy-demo",
                        cx.text("policy.checks.load_demo"),
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| load_policy_samples(s, false))
                    .build(cx),
                ),
            ));
        }
        None => {}
    }
    let result = result_region(
        cx,
        "policy-grc-policy-right",
        cx.text("policy.checks.findings"),
        trailing,
        scroll,
    );
    tool(app, cx, "policy-grc-policy-body", width, input, result)
}

// ---- Tab 2: Abuse Control (ACE) -----------------------------------------------------------
