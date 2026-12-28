//! Attestation and board report tool.

use super::*;

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let st = &app.policy_grc.checks;

    let bar = ui::part::title_strip(
        t,
        "policy-grc-attest-bar",
        Some(cx.text("policy.attest.title")),
        None,
        None,
        [],
    );
    let input = region(
        "policy-grc-attest-left",
        t,
        bar,
        [
            paste_in_note(
                cx,
                "policy-grc-attest-paste-note",
                cx.text("policy.attest.paste_note"),
            ),
            ui::code_editor(
                cx,
                "policy-grc-attest-input-code",
                CodeEditor::new(
                    "policy-grc-attest-input",
                    cx.text("policy.attest.editor"),
                    st.attestation_input.as_str(),
                )
                .language("json")
                .on_change(|s: &mut App, _, v| s.policy_grc.checks.attestation_input = v),
            ),
        ],
    );

    let rw = st.splits.result_w(width);
    let export_title = st.export_format.title_key();
    let trailing = vec![
        ui::select("policy-grc-attest-fmt", cx.text("policy.export.format"))
            .options(EXPORT_FORMAT_KEYS.map(|key| cx.text(key)))
            .selected(Some(st.export_format.index()))
            .open(st.export_format_open)
            .on_open(|s: &mut App, open| s.policy_grc.checks.export_format_open = open)
            .on_choose(|s, idx| {
                s.policy_grc.checks.export_format = ExportFormat::from_index(idx);
                render_active_export(s, false);
            })
            .max_w(180.0)
            .build(cx),
        ui::icon_button(
            cx,
            "policy-grc-attest-copy",
            cx.text("policy.attest.copy_export"),
            Builtin::Copy,
        )
        .disabled(st.export_preview.is_none())
        .on_press(move |s: &mut App, act: &mut Act| {
            if let Some(content) = &s.policy_grc.checks.export_preview {
                act.copy(content.clone());
                let title = s.text(export_title);
                s.toast(
                    Tone::Success,
                    s.format("policy.attest.copied", &[("title", &title)]),
                );
            }
        })
        .build(cx),
    ];

    let mut scroll = result_scroll(cx, "policy-grc-attest-right-scroll");
    if let Some(err) = &st.attestation_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-attest-error",
            &err.to_string(),
            |s: &mut App, _| run_attestation_export_action(s, true),
        ));
    }
    if let Some(err) = &st.export_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-attest-error",
            &err.to_string(),
            |s: &mut App, _| render_active_export(s, true),
        ));
    }
    if let Some(att) = &st.attestation {
        scroll = scroll.child(ui::section_header(
            cx,
            "policy-grc-attestation-head",
            cx.text("policy.attest.attestation"),
            [copy_button(
                cx,
                "policy-grc-copy-digest",
                cx.text("policy.attest.copy_digest"),
                Some(att.attestation_digest_blake3.clone()),
                "policy.attest.digest_copied",
            )],
        ));
        scroll = scroll.child(summary(
            cx,
            "policy-grc-attest-metrics",
            [
                (
                    cx.text("policy.attest.client"),
                    att.client_org.clone(),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.attest.retest"),
                    cx.format(
                        "policy.checks.from_to",
                        &[("from", &att.original_test_date), ("to", &att.retest_date)],
                    ),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.attest.redactions"),
                    att.redaction_count.to_string(),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.retest.verified_fixed"),
                    cx.format(
                        "policy.checks.of",
                        &[
                            ("n", &att.verified_fixed_count),
                            ("total", &att.total_findings),
                        ],
                    ),
                    if att.still_open_count == 0 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                (
                    cx.text("policy.attest.partly_mitigated"),
                    att.partially_mitigated_count.to_string(),
                    Tone::Neutral,
                ),
                (
                    cx.text("policy.retest.still_open"),
                    att.still_open_count.to_string(),
                    if att.still_open_count > 0 {
                        Tone::Danger
                    } else {
                        Tone::Neutral
                    },
                ),
                (
                    cx.text("policy.retest.accepted_risk"),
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
                .child(table_head(
                    cx,
                    "policy-grc-attest-panel-head",
                    cx.text("policy.export.preview"),
                ))
                .child(preview(cx, "policy-grc-attest-panel", text));
        }
        None if st.export_error.is_none() && st.attestation_error.is_none() => {
            scroll = scroll.child(ui::empty_state(
                cx,
                "policy-grc-attest-empty",
                cx.text("policy.attest.empty"),
                Some(cx.text("policy.attest.empty_body")),
                Some(
                    ui::button(
                        cx,
                        "policy-grc-attest-demo",
                        cx.text("policy.checks.load_demo"),
                        Kind::Quiet,
                    )
                    .on_press(|s: &mut App, _| {
                        s.policy_grc.checks.attestation_input = sample_attestation_input_json(true);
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
                            cx.text(retest_status_key(f.retest_status)),
                            tone_ink(t, retest_status_tone(f.retest_status)),
                        ),
                        grid::words(&ink, f.title.replace('`', ""), ink.body),
                        grid::mono(&ink, f.verification_evidence_digest.as_str(), ink.body),
                    ],
                )
            })
            .collect();
        scroll = scroll
            .child(table_head(
                cx,
                "policy-grc-retest-head",
                cx.text("policy.attest.retested"),
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::under_strip(cx.theme(), ui::Surface::Island),
                    &[
                        grid::Col::text(cx.text("policy.col.finding"), 112.0).drops(2),
                        grid::Col::text(cx.text("policy.col.severity"), 104.0),
                        grid::Col::text(cx.text("ui.status"), 136.0),
                        grid::Col::fill(cx.text("policy.gaps.title"), 160.0),
                        grid::Col::text(cx.text("policy.attest.col_digest"), 140.0).drops(1),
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
                        grid::words(&ink, cx.text(workflow_kind_key(node.kind)), ink.body),
                        grid::words(
                            &ink,
                            cx.text(workflow_risk_key(node.risk)),
                            tone_ink(t, workflow_risk_tone(node.risk)),
                        ),
                        grid::words(&ink, node.title.as_str(), ink.body),
                        grid::mono(
                            &ink,
                            if node.next.is_empty() {
                                cx.text("policy.attest.end").to_string()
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
                    (
                        cx.text("policy.attest.stages"),
                        wf.nodes.len().to_string(),
                        Tone::Neutral,
                    ),
                    (
                        cx.text("policy.attest.standards"),
                        wf.standards.join(", "),
                        Tone::Neutral,
                    ),
                ],
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::text(cx.text("policy.node.stage"), 140.0),
                        grid::Col::text(cx.text("ui.kind"), 132.0).drops(2),
                        grid::Col::text(cx.text("policy.attest.col_risk"), 80.0),
                        grid::Col::fill(cx.text("policy.attest.col_step"), 160.0),
                        grid::Col::text(cx.text("policy.attest.col_next"), 140.0).drops(1),
                    ],
                )
                .fit(rw)
                .block("policy-grc-w19-dag", lines),
            );
    }

    let result = result_region(
        cx,
        "policy-grc-attest-right",
        cx.text("policy.tab.export"),
        trailing,
        scroll,
    );
    tool(app, cx, "policy-grc-attest-body", width, input, result)
}

// ---- Unit Tests ---------------------------------------------------------------------------
