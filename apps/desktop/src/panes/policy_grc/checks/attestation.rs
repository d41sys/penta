//! Attestation and board report tool.

use super::*;

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.policy_grc.checks;

    let bar = ui::toolbar("policy-grc-attest-bar", st.splits.input_w(width))
        .start(bar_title(cx, "Retest attestation"))
        .end(run_item(
            cx,
            "policy-grc-attest-run",
            "Generate",
            false,
            |s| {
                run_attestation_export_action(s, true);
            },
        ))
        .more(
            MenuOption::new("Load sample with secrets to redact").on_press(|s: &mut App, _| {
                s.policy_grc.checks.attestation_input = sample_attestation_input_json(true);
                run_attestation_export_action(s, true);
            }),
        )
        .more(
            MenuOption::new("Load clean sample").on_press(|s: &mut App, _| {
                s.policy_grc.checks.attestation_input = sample_attestation_input_json(false);
                run_attestation_export_action(s, true);
            }),
        )
        .build(app, cx);
    let input = region(
        "policy-grc-attest-left",
        t,
        bar,
        [
            paste_in_note(
                cx,
                "policy-grc-attest-paste-note",
                "Paste-in: builds the letter from the JSON below, not from this workspace's findings.",
            ),
            ui::code_editor(
                cx,
                "policy-grc-attest-input-code",
                CodeEditor::new(
                    "policy-grc-attest-input",
                    "Retest attestation input JSON",
                    st.attestation_input.as_str(),
                )
                .language("json")
                .on_change(|s: &mut App, _, v| s.policy_grc.checks.attestation_input = v),
            ),
        ],
    );

    let rw = st.splits.result_w(width);
    let export_title = st.export_format.title();
    let trailing = vec![
        ui::select("policy-grc-attest-fmt", "Export format")
            .options(EXPORT_FORMAT_LABELS)
            .selected(Some(st.export_format.index()))
            .open(st.export_format_open)
            .on_open(|s: &mut App, open| s.policy_grc.checks.export_format_open = open)
            .on_choose(|s, idx| {
                s.policy_grc.checks.export_format = ExportFormat::from_index(idx);
                render_active_export(s, false);
            })
            .max_w(180.0)
            .build(cx),
        ui::icon_button(cx, "policy-grc-attest-copy", "Copy export", Builtin::Copy)
            .disabled(st.export_preview.is_none())
            .on_press(move |s: &mut App, act: &mut Act| {
                if let Some(content) = &s.policy_grc.checks.export_preview {
                    act.copy(content.clone());
                    s.toast(Tone::Success, format!("Copied the {export_title}."));
                }
            })
            .build(cx),
    ];

    let mut scroll = result_scroll(cx, "policy-grc-attest-right-scroll");
    if let Some(err) = &st.attestation_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-attest-error",
            err,
            |s: &mut App, _| run_attestation_export_action(s, true),
        ));
    }
    if let Some(err) = &st.export_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-attest-error",
            err,
            |s: &mut App, _| render_active_export(s, true),
        ));
    }
    if let Some(att) = &st.attestation {
        scroll = scroll.child(ui::section_header(
            cx,
            "policy-grc-attestation-head",
            "Attestation",
            [copy_button(
                cx,
                "policy-grc-copy-digest",
                "Copy BLAKE3 digest",
                Some(att.attestation_digest_blake3.clone()),
                "Copied the attestation digest.",
            )],
        ));
        scroll = scroll.child(summary(
            cx,
            "policy-grc-attest-metrics",
            [
                ("Client", att.client_org.clone(), Tone::Neutral),
                (
                    "Retest",
                    format!("{} to {}", att.original_test_date, att.retest_date),
                    Tone::Neutral,
                ),
                ("Redactions", att.redaction_count.to_string(), Tone::Neutral),
                (
                    "Verified fixed",
                    format!("{} of {}", att.verified_fixed_count, att.total_findings),
                    if att.still_open_count == 0 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                (
                    "Partly mitigated",
                    att.partially_mitigated_count.to_string(),
                    Tone::Neutral,
                ),
                (
                    "Still open",
                    att.still_open_count.to_string(),
                    if att.still_open_count > 0 {
                        Tone::Danger
                    } else {
                        Tone::Neutral
                    },
                ),
                (
                    "Accepted risk",
                    att.accepted_risk_count.to_string(),
                    Tone::Neutral,
                ),
                (
                    "BLAKE3",
                    att.attestation_digest_blake3.clone(),
                    Tone::Neutral,
                ),
            ],
        ));
    }
    match &st.export_preview {
        Some(text) => {
            scroll = scroll
                .child(table_head(cx, "policy-grc-attest-panel-head", "Preview"))
                .child(preview(cx, "policy-grc-attest-panel", text));
        }
        None if st.export_error.is_none() && st.attestation_error.is_none() => {
            scroll = scroll.child(ui::empty_state(
                cx,
                "policy-grc-attest-empty",
                "No attestation yet",
                Some(
                    "Paste the retest input on the left and press Generate to preview the letter, redacted. Or try the demo data.",
                ),
                Some(
                    ui::button(cx, "policy-grc-attest-demo", "Load demo data", Kind::Quiet)
                        .on_press(|s: &mut App, _| {
                            s.policy_grc.checks.attestation_input =
                                sample_attestation_input_json(true);
                            run_attestation_export_action(s, true);
                        })
                        .build(cx),
                ),
            ));
        }
        None => {}
    }

    if let Some(att) = &st.attestation
        && !att.findings.is_empty()
    {
        let lines = att
            .findings
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                grid::Line::new(
                    format!("policy-grc-retest-finding-{idx}"),
                    vec![
                        grid::mono(&ink, f.finding_id.as_str(), ink.body),
                        grid::words(&ink, ui::text::capitalize(&f.severity), ink.body),
                        grid::words(
                            &ink,
                            words(f.retest_status.label()),
                            tone_ink(t, retest_status_tone(f.retest_status)),
                        ),
                        grid::words(&ink, f.title.as_str(), ink.body),
                        grid::mono(&ink, f.verification_evidence_digest.as_str(), ink.body),
                    ],
                )
            })
            .collect();
        scroll = scroll
            .child(table_head(
                cx,
                "policy-grc-retest-head",
                "Retested findings",
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::under_strip(cx.theme(), ui::Surface::Island),
                    &[
                        grid::Col::text("Finding", 112.0).drops(2),
                        grid::Col::text("Severity", 88.0),
                        grid::Col::text("Status", 136.0),
                        grid::Col::fill("Title", 160.0),
                        grid::Col::text("Evidence digest", 140.0).drops(1),
                    ],
                )
                .fit(rw)
                .block("policy-grc-retest-register", lines),
            );
    }

    if let Some(wf) = &st.w19_workflow {
        let lines = wf
            .nodes
            .iter()
            .enumerate()
            .map(|(idx, node)| {
                grid::Line::new(
                    format!("policy-grc-w19-node-{idx}"),
                    vec![
                        grid::mono(&ink, node.id.as_str(), ink.body),
                        grid::words(&ink, workflow_kind_label(node.kind), ink.body),
                        grid::words(
                            &ink,
                            workflow_risk_label(node.risk),
                            tone_ink(t, workflow_risk_tone(node.risk)),
                        ),
                        grid::words(&ink, node.title.as_str(), ink.body),
                        grid::mono(
                            &ink,
                            if node.next.is_empty() {
                                "End".to_string()
                            } else {
                                node.next.join(", ")
                            },
                            ink.body,
                        ),
                    ],
                )
            })
            .collect();
        scroll = scroll
            .child(table_head(cx, "policy-grc-w19-head", &wf.name))
            .child(summary(
                cx,
                "policy-grc-w19-facts",
                [
                    ("Workflow", wf.id.clone(), Tone::Neutral),
                    ("Stages", wf.nodes.len().to_string(), Tone::Neutral),
                    ("Standards", wf.standards.join(", "), Tone::Neutral),
                ],
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text("Stage", 140.0),
                        grid::Col::text("Kind", 132.0).drops(2),
                        grid::Col::text("Risk", 80.0),
                        grid::Col::fill("Step", 160.0),
                        grid::Col::text("Next", 140.0).drops(1),
                    ],
                )
                .fit(rw)
                .block("policy-grc-w19-dag", lines),
            );
    }

    let result = result_region(cx, "policy-grc-attest-right", "Export", trailing, scroll);
    tool(app, cx, "policy-grc-attest-body", width, input, result)
}

// ---- Unit Tests ---------------------------------------------------------------------------
