//! Compliance and maturity tool.

use super::*;

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.policy_grc.checks;

    let section_select = ui::select("policy-grc-cm-editor-kind", "Input")
        .options(GRC_EDITOR_LABELS)
        .selected(Some(st.grc_input_section.index()))
        .open(st.grc_input_open)
        .on_open(|s: &mut App, open| s.policy_grc.checks.grc_input_open = open)
        .on_choose(|s, idx| {
            s.policy_grc.checks.grc_input_section = GrcInputSection::from_index(idx)
        })
        .max_w(180.0)
        .build(cx);
    let bar = ui::toolbar("policy-grc-cm-bar", st.splits.input_w(width))
        .start(Item::new(
            section_select,
            select_w(t, &GRC_EDITOR_LABELS, 180.0),
        ))
        .more(
            MenuOption::new("Fill drift from workspace")
                .on_press(|s: &mut App, _| fill_drift_from_workspace(s)),
        )
        .build(app, cx);
    let (editor_key, editor_label, editor_value) = match st.grc_input_section {
        GrcInputSection::Drift => (
            "policy-grc-drift-editor",
            "Baseline and current compliance snapshot JSON",
            &st.drift_input,
        ),
        GrcInputSection::Tprm => (
            "policy-grc-tprm-editor",
            "Questionnaire and verified evidence JSON",
            &st.tprm_input,
        ),
        GrcInputSection::Maturity => (
            "policy-grc-maturity-editor",
            "OWASP SAMM and NIST CSF 2.0 scorecard input JSON",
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
                match active_section {
                    GrcInputSection::Drift => {
                        "Drift compares two snapshots. Fill from workspace takes the baseline saved in Controls and the current posture."
                    }
                    GrcInputSection::Tprm => {
                        "Paste-in: drafts answers from the questions and evidence below, not from this workspace."
                    }
                    GrcInputSection::Maturity => {
                        "Paste-in: scores the SAMM and CSF answers below, not this workspace."
                    }
                },
            ),
            ui::code_editor(cx, "policy-grc-cm-editor", editor),
        ],
    );

    let rw = st.splits.result_w(width);
    let mut scroll = result_scroll(cx, "policy-grc-cm-right-scroll");
    // Control drift.
    scroll = scroll.child(table_head(cx, "policy-grc-drift-head", "Control drift"));
    if let Some(err) = &st.drift_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-drift-error",
            err,
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(drift) = &st.drift_report {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-drift-metrics",
            [
                (
                    "Framework",
                    drift.framework.display_name().to_string(),
                    Tone::Neutral,
                ),
                (
                    "Snapshots",
                    format!(
                        "{} to {}",
                        drift.baseline_snapshot_id, drift.current_snapshot_id
                    ),
                    Tone::Neutral,
                ),
                (
                    "Pass rate",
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
                    "Regressions",
                    drift.regressions.len().to_string(),
                    if drift.regressions.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Danger
                    },
                ),
                (
                    "Improvements",
                    drift.improvements.len().to_string(),
                    Tone::Neutral,
                ),
                (
                    "Unchanged",
                    drift.unchanged_count.to_string(),
                    Tone::Neutral,
                ),
            ],
        ));
        if drift.drift_items.is_empty() {
            scroll = scroll.child(note(
                cx,
                "policy-grc-drift-none",
                "No control changed between the snapshots.",
                None,
            ));
        } else {
            let lines = drift
                .drift_items
                .iter()
                .enumerate()
                .map(|(idx, item)| {
                    let from = item
                        .baseline_status
                        .map_or_else(|| "None".to_string(), |s| words(s.label()));
                    let to = item
                        .current_status
                        .map_or_else(|| "none".to_string(), |s| s.label().to_lowercase());
                    grid::Line::new(
                        format!("policy-grc-drift-item-{idx}"),
                        vec![
                            grid::words(
                                &ink,
                                drift_kind_label(item.drift_kind),
                                tone_ink(t, drift_kind_tone(item.drift_kind)),
                            ),
                            grid::mono(&ink, item.control_id.as_str(), ink.body),
                            grid::words(&ink, format!("{from} to {to}"), ink.body),
                            grid::words(&ink, item.title.as_str(), ink.body),
                            grid::words(&ink, item.detail.as_str(), ink.body),
                        ],
                    )
                })
                .collect();
            scroll = scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Change", 96.0),
                        grid::Col::text("Control", 112.0).drops(2),
                        grid::Col::text("Status", 160.0).drops(3),
                        grid::Col::fill("Control title", 160.0),
                        grid::Col::fill("Detail", 160.0).drops(1),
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
        "Vendor questionnaire",
    ));
    if let Some(err) = &st.tprm_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-tprm-error",
            err,
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(tprm) = &st.tprm_report {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-tprm-metrics",
            [
                ("Questions", tprm.total_questions.to_string(), Tone::Neutral),
                ("Evidenced", tprm.evidenced_count.to_string(), Tone::Success),
                (
                    "Partly evidenced",
                    tprm.partially_evidenced_count.to_string(),
                    if tprm.partially_evidenced_count > 0 {
                        Tone::Warning
                    } else {
                        Tone::Neutral
                    },
                ),
                (
                    "Not evidenced",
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
                                words(ans.status.label()),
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
                        grid::Col::text("Question", 96.0).drops(1),
                        grid::Col::text("Status", 136.0),
                        grid::Col::fill("Prompt", 160.0),
                        grid::Col::num("Evidence", 80.0).drops(2),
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
                    &[("Draft answer", &ans.draft_response), ("Evidence", &cites)],
                ));
            }
        }
    }

    // Maturity.
    scroll = scroll.child(table_head(cx, "policy-grc-maturity-head", "Maturity"));
    if let Some(err) = &st.maturity_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-maturity-error",
            err,
            |s: &mut App, _| run_compliance_maturity_action(s, true),
        ));
    }
    if let Some(card) = &st.maturity_scorecard {
        scroll = scroll.child(summary(
            cx,
            "policy-grc-maturity-metrics",
            [
                ("Organization", card.organization.clone(), Tone::Neutral),
                (
                    "OWASP SAMM",
                    format!(
                        "{:.2} of 3, {}",
                        card.overall_samm_score, card.samm_maturity_tier
                    ),
                    Tone::Neutral,
                ),
                (
                    "NIST CSF 2.0",
                    format!(
                        "Tier {:.2} of 4, {}",
                        card.overall_csf_tier, card.csf_maturity_tier
                    ),
                    Tone::Neutral,
                ),
                (
                    "Gaps",
                    card.gap_recommendations.len().to_string(),
                    if card.gap_recommendations.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                ("Assessed", card.assessment_date.to_string(), Tone::Neutral),
            ],
        ));
        let samm = card.samm_per_function.iter().map(|(func, score)| {
            (
                "SAMM",
                func.display_name().to_string(),
                format!("{score:.2} of 3"),
            )
        });
        let csf = card.csf_per_function.iter().map(|(func, tier)| {
            (
                "CSF 2.0",
                func.display_name().to_string(),
                format!("{tier:.2} of 4"),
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
                    grid::Col::text("Framework", 96.0),
                    grid::Col::fill("Function", 160.0),
                    grid::Col::num("Score", 96.0),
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
                                ui::text::capitalize(&gap.priority),
                                tone_ink(t, gap_priority_tone(&gap.priority)),
                            ),
                            grid::words(&ink, gap.framework.as_str(), ink.body),
                            grid::words(&ink, gap.function.as_str(), ink.body),
                            grid::figure(
                                &ink,
                                format!("{:.2} to {:.2}", gap.current_score, gap.target_score),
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
                    "Maturity gaps",
                ))
                .child(
                    grid::Table::new(
                        &grid::Ink::under_strip(cx.theme(), ui::Surface::Island),
                        &[
                            grid::Col::text("Priority", 80.0),
                            grid::Col::text("Framework", 96.0).drops(2),
                            grid::Col::text("Function", 120.0).drops(1),
                            grid::Col::num("Score", 112.0).drops(3),
                            grid::Col::fill("Recommendation", 160.0),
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
            "No report yet",
            Some(
                "Paste snapshots, a vendor questionnaire or a maturity scorecard on the left and press Evaluate. Or try the demo data.",
            ),
            Some(
                ui::button(cx, "policy-grc-cm-demo", "Load demo data", Kind::Quiet)
                    .on_press(|s: &mut App, _| reset_compliance_samples(s))
                    .build(cx),
            ),
        ));
    }

    let result = result_region(
        cx,
        "policy-grc-cm-right",
        "Compliance report",
        Vec::new(),
        scroll,
    );
    tool(app, cx, "policy-grc-cm-body", width, input, result)
}

// ---- Tab 4: Attestation & Board Export ----------------------------------------------------
