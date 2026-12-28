//! Compliance and maturity tool.

use super::*;

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.policy_grc.checks;

    let section_select = ui::select("policy-grc-cm-editor-kind", cx.text("policy.checks.input"))
        .options(GRC_EDITOR_KEYS.map(|key| cx.text(key)))
        .selected(Some(st.grc_input_section.index()))
        .open(st.grc_input_open)
        .on_open(|s: &mut App, open| s.policy_grc.checks.grc_input_open = open)
        .on_choose(|s, idx| {
            s.policy_grc.checks.grc_input_section = GrcInputSection::from_index(idx)
        })
        .max_w(180.0)
        .build(cx);
    let bar = ui::part::title_strip(
        t,
        "policy-grc-cm-bar",
        Some(cx.text("policy.checks.input")),
        None,
        None,
        [section_select],
    );
    let (editor_key, editor_label, editor_value) = match st.grc_input_section {
        GrcInputSection::Drift => (
            "policy-grc-drift-editor",
            cx.text("policy.cm.drift_editor"),
            &st.drift_input,
        ),
        GrcInputSection::Tprm => (
            "policy-grc-tprm-editor",
            cx.text("policy.cm.tprm_editor"),
            &st.tprm_input,
        ),
        GrcInputSection::Maturity => (
            "policy-grc-maturity-editor",
            cx.text("policy.cm.maturity_editor"),
            &st.maturity_input,
        ),
    };
    let active_section = st.grc_input_section;
    let editor = CodeEditor::new(editor_key, editor_label, editor_value.as_str())
        .language("json")
        .on_change(move |s: &mut App, _, v| match active_section {
            GrcInputSection::Drift => s.policy_grc.checks.drift_input = v,
            GrcInputSection::Tprm => s.policy_grc.checks.tprm_input = v,
            GrcInputSection::Maturity => s.policy_grc.checks.maturity_input = v,
        });
    let input = region(
        "policy-grc-cm-left",
        t,
        bar,
        [
            paste_in_note(
                cx,
                "policy-grc-cm-paste-note",
                cx.text(match active_section {
                    GrcInputSection::Drift => "policy.cm.drift_note",
                    GrcInputSection::Tprm => "policy.cm.tprm_note",
                    GrcInputSection::Maturity => "policy.cm.maturity_note",
                }),
            ),
            ui::code_editor(cx, "policy-grc-cm-editor", editor),
        ],
    );

    let rw = st.splits.result_w(width);
    let mut scroll = result_scroll(cx, "policy-grc-cm-right-scroll");
    // Control drift.
    scroll = scroll.child(table_head(
        cx,
        "policy-grc-drift-head",
        cx.text("policy.cm.control_drift"),
    ));
    if let Some(err) = &st.drift_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-drift-error",
            &err.to_string(),
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(drift) = &st.drift_report {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-drift-metrics",
            [
                (
                    cx.text("policy.framework"),
                    drift.framework.display_name().to_string(),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.cm.snapshots"),
                    cx.format(
                        "policy.checks.from_to",
                        &[
                            ("from", &drift.baseline_snapshot_id),
                            ("to", &drift.current_snapshot_id),
                        ],
                    ),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.cm.pass_rate"),
                    format!(
                        "{:.1}% ({:+.1})",
                        drift.current_pass_rate, drift.pass_rate_delta
                    ),
                    if drift.pass_rate_delta >= 0.0 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                (
                    cx.text("policy.cm.regressions"),
                    drift.regressions.len().to_string(),
                    if drift.regressions.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Danger
                    },
                ),
                (
                    cx.text("policy.cm.improvements"),
                    drift.improvements.len().to_string(),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.cm.unchanged"),
                    drift.unchanged_count.to_string(),
                    Tone::Neutral,
                ),
            ],
        ));
        if drift.drift_items.is_empty() {
            scroll = scroll.child(note(
                cx,
                "policy-grc-drift-none",
                cx.text("policy.cm.no_change"),
                None,
            ));
        } else {
            let lines = drift
                .drift_items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let from = cx.text(item.baseline_status.map_or("ui.none", control_status_key));
                    let to = cx.text(
                        item.current_status
                            .map_or("policy.result.low_none", control_status_low_key),
                    );
                    grid::Line::new(
                        format!("policy-grc-drift-item-{idx}"),
                        vec![
                            grid::words(
                                &ink,
                                cx.text(drift_kind_key(item.drift_kind)),
                                tone_ink(t, drift_kind_tone(item.drift_kind)),
                            ),
                            grid::mono(&ink, item.control_id.as_str(), ink.body),
                            grid::words(
                                &ink,
                                cx.format("policy.checks.from_to", &[("from", &from), ("to", &to)]),
                                ink.body,
                            ),
                            grid::words(&ink, item.title.replace('`', ""), ink.body),
                            grid::words(&ink, item.detail.replace('`', ""), ink.body),
                        ],
                    )
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text(cx.text("policy.cm.col_change"), 96.0),
                        grid::Col::text(cx.text("policy.col.control"), 112.0).drops(2),
                        grid::Col::text(cx.text("ui.status"), 160.0).drops(3),
                        grid::Col::fill(cx.text("policy.cm.col_control_title"), 160.0),
                        grid::Col::fill(cx.text("policy.evidence.detail"), 160.0).drops(1),
                    ],
                )
                .fit(rw)
                .block("policy-grc-drift-items", lines),
            );
        }
    }

    // Vendor questionnaire.
    scroll = scroll.child(table_head(
        cx,
        "policy-grc-tprm-head",
        cx.text("policy.cm.questionnaire"),
    ));
    if let Some(err) = &st.tprm_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-tprm-error",
            &err.to_string(),
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(tprm) = &st.tprm_report {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-tprm-metrics",
            [
                (
                    cx.text("policy.cm.questions"),
                    tprm.total_questions.to_string(),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.control.evidenced_status"),
                    tprm.evidenced_count.to_string(),
                    Tone::Success,
                ),
                (
                    cx.text("policy.cm.partly_evidenced"),
                    tprm.partially_evidenced_count.to_string(),
                    if tprm.partially_evidenced_count > 0 {
                        Tone::Warning
                    } else {
                        Tone::Neutral
                    },
                ),
                (
                    cx.text("policy.result.not_evidenced"),
                    tprm.not_evidenced_count.to_string(),
                    if tprm.not_evidenced_count > 0 {
                        Tone::Danger
                    } else {
                        Tone::Success
                    },
                ),
            ],
        ));
        if !tprm.answers.is_empty() {
            let sel = st.tprm_sel.min(tprm.answers.len() - 1);
            let lines = tprm
                .answers
                .iter()
                .enumerate()
                .map(|(idx, ans)| {
                    grid::Line::new(
                        format!("policy-grc-tprm-ans-{idx}"),
                        vec![
                            grid::mono(&ink, ans.question_id.as_str(), ink.body),
                            grid::words(
                                &ink,
                                cx.text(tprm_status_key(ans.status)),
                                tone_ink(t, tprm_status_tone(ans.status)),
                            ),
                            grid::words(&ink, ans.prompt.as_str(), ink.body),
                            grid::figure(&ink, ans.matched_evidence_ids.len().to_string()),
                        ],
                    )
                    .chosen(idx == sel, move |s: &mut App| {
                        s.policy_grc.checks.tprm_sel = idx
                    })
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text(cx.text("policy.cm.col_question"), 96.0).drops(1),
                        grid::Col::text(cx.text("ui.status"), 136.0),
                        grid::Col::fill(cx.text("policy.cm.col_prompt"), 160.0),
                        grid::Col::num(cx.text("policy.tab.evidence"), 80.0).drops(2),
                    ],
                )
                .fit(rw)
                .block("policy-grc-tprm-answers", lines),
            );
            if let Some(ans) = tprm.answers.get(sel) {
                let cites = ans
                    .matched_evidence_ids
                    .iter()
                    .zip(ans.evidence_digests.iter())
                    .map(|(id, digest)| format!("{id} ({digest})"))
                    .collect::<Vec<_>>()
                    .join("\n");
                scroll = scroll.child(detail(
                    cx,
                    "policy-grc-tprm-detail",
                    &ans.prompt,
                    &[
                        (cx.text("policy.cm.draft_answer"), &ans.draft_response),
                        (cx.text("policy.tab.evidence"), &cites),
                    ],
                ));
            }
        }
    }

    // Maturity.
    scroll = scroll.child(table_head(
        cx,
        "policy-grc-maturity-head",
        cx.text("policy.cm.maturity"),
    ));
    if let Some(err) = &st.maturity_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-maturity-error",
            &err.to_string(),
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(card) = &st.maturity_scorecard {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-maturity-metrics",
            [
                (
                    cx.text("policy.cm.organization"),
                    card.organization.clone(),
                    Tone::Neutral,
                ),
                (
                    "OWASP SAMM",
                    cx.format(
                        "policy.cm.samm_overall",
                        &[
                            ("score", &format_args!("{:.2}", card.overall_samm_score)),
                            ("tier", &card.samm_maturity_tier),
                        ],
                    ),
                    Tone::Neutral,
                ),
                (
                    "NIST CSF 2.0",
                    cx.format(
                        "policy.cm.csf_overall",
                        &[
                            ("score", &format_args!("{:.2}", card.overall_csf_tier)),
                            ("tier", &card.csf_maturity_tier),
                        ],
                    ),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.tab.gaps"),
                    card.gap_recommendations.len().to_string(),
                    if card.gap_recommendations.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                (
                    cx.text("policy.cm.assessed"),
                    card.assessment_date.to_string(),
                    Tone::Neutral,
                ),
            ],
        ));
        let samm = card.samm_per_function.iter().map(|(func, score)| {
            (
                "SAMM",
                func.display_name().to_string(),
                cx.format(
                    "policy.checks.of",
                    &[("n", &format_args!("{score:.2}")), ("total", &3)],
                ),
            )
        });
        let csf = card.csf_per_function.iter().map(|(func, tier)| {
            (
                "CSF 2.0",
                func.display_name().to_string(),
                cx.format(
                    "policy.checks.of",
                    &[("n", &format_args!("{tier:.2}")), ("total", &4)],
                ),
            )
        });
        let lines = samm
            .chain(csf)
            .enumerate()
            .map(|(idx, (framework, func, score))| {
                grid::Line::new(
                    format!("policy-grc-maturity-fn-{idx}"),
                    vec![
                        grid::words(&ink, framework, ink.body),
                        grid::words(&ink, func, ink.body),
                        grid::figure(&ink, score),
                    ],
                )
            })
            .collect();
        scroll = scroll.child(
            grid::Table::new(
                &grid::Ink::of(cx.theme()),
                &[
                    grid::Col::text(cx.text("policy.framework"), 96.0),
                    grid::Col::fill(cx.text("policy.cm.col_function"), 160.0),
                    grid::Col::num(cx.text("policy.cm.col_score"), 96.0),
                ],
            )
            .fit(rw)
            .block("policy-grc-maturity-functions", lines),
        );
        if !card.gap_recommendations.is_empty() {
            let lines = card
                .gap_recommendations
                .iter()
                .enumerate()
                .map(|(idx, gap)| {
                    grid::Line::new(
                        format!("policy-grc-maturity-gap-{idx}"),
                        vec![
                            grid::words(
                                &ink,
                                gap_priority_key(&gap.priority).map_or_else(
                                    || ui::text::capitalize(&gap.priority),
                                    |key| cx.text(key).to_string(),
                                ),
                                tone_ink(t, gap_priority_tone(&gap.priority)),
                            ),
                            grid::words(&ink, gap.framework.as_str(), ink.body),
                            grid::words(&ink, gap.function.as_str(), ink.body),
                            grid::figure(
                                &ink,
                                cx.format(
                                    "policy.checks.from_to",
                                    &[
                                        ("from", &format_args!("{:.2}", gap.current_score)),
                                        ("to", &format_args!("{:.2}", gap.target_score)),
                                    ],
                                ),
                            ),
                            grid::words(&ink, gap.recommendation.as_str(), ink.body),
                        ],
                    )
                })
                .collect();
            scroll = scroll
                .child(table_head(
                    cx,
                    "policy-grc-maturity-gaps-head",
                    cx.text("policy.cm.maturity_gaps"),
                ))
                .child(
                    grid::Table::new(
                        &grid::Ink::under_strip(cx.theme(), ui::Surface::Island),
                        &[
                            grid::Col::text(cx.text("policy.cm.col_priority"), 80.0),
                            grid::Col::text(cx.text("policy.framework"), 96.0).drops(2),
                            grid::Col::text(cx.text("policy.cm.col_function"), 120.0).drops(1),
                            grid::Col::num(cx.text("policy.cm.col_score"), 112.0).drops(3),
                            grid::Col::fill(cx.text("policy.cm.col_recommendation"), 160.0),
                        ],
                    )
                    .fit(rw)
                    .block("policy-grc-maturity-gaps", lines),
                );
        }
    }

    if st.drift_report.is_none()
        && st.tprm_report.is_none()
        && st.maturity_scorecard.is_none()
        && st.drift_error.is_none()
        && st.tprm_error.is_none()
        && st.maturity_error.is_none()
    {
        scroll = result_scroll(cx, "policy-grc-cm-right-scroll").child(ui::empty_state(
            cx,
            "policy-grc-cm-empty",
            cx.text("policy.cm.empty"),
            Some(cx.text("policy.cm.empty_body")),
            Some(
                ui::button(
                    cx,
                    "policy-grc-cm-demo",
                    cx.text("policy.checks.load_demo"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| reset_compliance_samples(s))
                .build(cx),
            ),
        ));
    }

    let result = result_region(
        cx,
        "policy-grc-cm-right",
        cx.text("policy.cm.report"),
        Vec::new(),
        scroll,
    );
    tool(app, cx, "policy-grc-cm-body", width, input, result)
}

// ---- Tab 4: Attestation & Board Export ----------------------------------------------------
