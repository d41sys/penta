//! Abuse-control tool.

use super::*;
use weft::row;

pub(super) fn view(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.policy_grc.checks;

    let scenario_select = ui::select("policy-grc-ace-scenario", "Scenario")
        .options(ACE_SCENARIO_LABELS)
        .selected(Some(st.ace_scenario_idx))
        .open(st.ace_scenario_open)
        .on_open(|s: &mut App, open| s.policy_grc.checks.ace_scenario_open = open)
        .on_choose(apply_ace_scenario_preset)
        .max_w(200.0)
        .build(cx);
    let bar = ui::part::title_strip(
        t,
        "policy-grc-ace-bar",
        Some("Probe"),
        None,
        None,
        [scenario_select],
    );
    let method_select = ui::select("policy-grc-ace-method", "HTTP method")
        .options(ACE_METHODS)
        .selected(Some(st.ace_method_idx))
        .open(st.ace_method_open)
        .on_open(|s: &mut App, open| s.policy_grc.checks.ace_method_open = open)
        .on_choose(|s, idx| s.policy_grc.checks.ace_method_idx = idx)
        .build(cx);
    // The part's inset, then the group's, on both sides.
    let cell_w = (st.splits.input_w(width).min(ui::form::COLUMN_W) - 4.0 * tk.inset).max(96.0);
    let cells = vec![
        (
            ui::form::Width::Short,
            ui::form::field(
                cx,
                "policy-grc-ace-method-row",
                "Method",
                method_select.w_full(),
            ),
        ),
        (
            ui::form::Width::Full,
            ui::form::field(
                cx,
                "policy-grc-ace-url-row",
                "Target URL",
                ui::field(
                    cx,
                    "policy-grc-ace-url",
                    "Scoped target URL",
                    st.ace_target_url.clone(),
                )
                .placeholder("http:// or https:// inside the scope")
                .on_change(|s: &mut App, a, v| {
                    s.policy_grc.checks.ace_target_url = v;
                    // Only an action reads the text: the view has nothing to redraw.
                    a.view_unchanged();
                })
                .build(cx),
            ),
        ),
        (
            ui::form::Width::Short,
            ui::form::field(
                cx,
                "policy-grc-ace-max-req-row",
                "Requests",
                ui::field(
                    cx,
                    "policy-grc-ace-max-req",
                    "Most requests to send",
                    st.ace_max_requests.clone(),
                )
                .placeholder(format!("1 to {MAX_ACE_REQUESTS}"))
                .on_change(|s: &mut App, a, v| {
                    s.policy_grc.checks.ace_max_requests = v;
                    // Only an action reads the text: the view has nothing to redraw.
                    a.view_unchanged();
                })
                .build(cx),
            ),
        ),
        (
            ui::form::Width::Short,
            ui::form::field(
                cx,
                "policy-grc-ace-delay-row",
                "Delay (ms)",
                ui::field(
                    cx,
                    "policy-grc-ace-delay",
                    "Delay between requests in ms",
                    st.ace_min_delay_ms.clone(),
                )
                .placeholder(format!("0 to {MAX_ACE_DELAY_MS}"))
                .on_change(|s: &mut App, a, v| {
                    s.policy_grc.checks.ace_min_delay_ms = v;
                    // Only an action reads the text: the view has nothing to redraw.
                    a.view_unchanged();
                })
                .build(cx),
            ),
        ),
        (
            ui::form::Width::Medium,
            ui::form::field(
                cx,
                "policy-grc-ace-statuses-row",
                "Block status",
                ui::field(
                    cx,
                    "policy-grc-ace-statuses",
                    "HTTP statuses that mean blocked",
                    st.ace_block_statuses.clone(),
                )
                .placeholder("429, 403, 423")
                .on_change(|s: &mut App, a, v| {
                    s.policy_grc.checks.ace_block_statuses = v;
                    // Only an action reads the text: the view has nothing to redraw.
                    a.view_unchanged();
                })
                .build(cx),
            ),
        ),
        (
            ui::form::Width::Full,
            ui::form::field(
                cx,
                "policy-grc-ace-markers-row",
                "Block words",
                ui::field(
                    cx,
                    "policy-grc-ace-markers",
                    "Response words that mean blocked",
                    st.ace_block_markers.clone(),
                )
                .placeholder("rate limit, locked, too many requests")
                .on_change(|s: &mut App, a, v| {
                    s.policy_grc.checks.ace_block_markers = v;
                    // Only an action reads the text: the view has nothing to redraw.
                    a.view_unchanged();
                })
                .build(cx),
            ),
        ),
        (
            ui::form::Width::Full,
            ui::form::field(
                cx,
                "policy-grc-ace-body-row",
                "Request body template",
                ui::text_area(
                    "policy-grc-ace-body-tpl",
                    "Request body template",
                    st.ace_body_template.clone(),
                )
                .placeholder("Optional JSON body; {{seq}} becomes the probe number")
                .mono()
                .min_height(96.0)
                .on_change(|s: &mut App, a, v| {
                    s.policy_grc.checks.ace_body_template = v;
                    // Only an action reads the text: the view has nothing to redraw.
                    a.view_unchanged();
                })
                .build(cx),
            ),
        ),
    ];
    let stop_on_first = ui::chip_toggle(
        cx,
        "policy-grc-ace-stop-first",
        "Stop on first block",
        st.ace_stop_on_first_block,
    )
    .on_change(|s: &mut App, _, on| s.policy_grc.checks.ace_stop_on_first_block = on)
    .build(cx);
    let form = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "policy-grc-ace-left-scroll", ui::Surface::Island)
        .pad_xy(tk.inset, tk.gap)
        .child(ui::form::group(
            cx,
            "policy-grc-ace-form",
            "",
            None,
            [
                ui::form::grid(cx, cell_w, cells),
                row().w_full().child(stop_on_first),
            ],
        ));
    let input = region("policy-grc-ace-left", t, bar, [form]);

    let rw = st.splits.result_w(width);
    let mut trailing = Vec::new();
    let mut scroll = result_scroll(cx, "policy-grc-ace-right-scroll");
    if st.ace_running {
        scroll = scroll.child(note(
            cx,
            "policy-grc-ace-running",
            "Sending the probes through the scope, the pinned resolver and the pacer…",
            None,
        ));
    }
    if let Some(err) = &st.ace_error {
        scroll = scroll.child(ui::tool::failed(
            cx,
            "policy-grc-ace-error",
            err,
            |s: &mut App, _| run_ace_test_action(s),
        ));
    }
    match &st.ace_report {
        Some(report) => {
            trailing.push(ui::tag(
                cx,
                if report.control_effective {
                    "Control effective"
                } else {
                    "Control not observed"
                },
                if report.control_effective {
                    Tone::Success
                } else {
                    Tone::Warning
                },
            ));
            let first_block = match (report.first_block_index, report.first_block_status) {
                (Some(idx), Some(status)) => format!("Probe {} (HTTP {status})", idx + 1),
                _ => "None".to_string(),
            };
            scroll = scroll
                .child(summary(
                    cx,
                    "policy-grc-ace-metrics",
                    [
                        (
                            "Scenario",
                            report.scenario.display_name().to_string(),
                            Tone::Neutral,
                        ),
                        (
                            "Blocked",
                            format!("{} of {}", report.blocked_count, report.requests_sent),
                            if report.blocked_count > 0 {
                                Tone::Success
                            } else {
                                Tone::Warning
                            },
                        ),
                        ("First block", first_block, Tone::Neutral),
                        ("p50", format!("{} ms", report.p50_ms), Tone::Neutral),
                        ("p95", format!("{} ms", report.p95_ms), Tone::Neutral),
                        ("Target", report.target_url_redacted.clone(), Tone::Neutral),
                        ("Receipt", report.receipt_blake3.clone(), Tone::Neutral),
                    ],
                ))
                .child(note(cx, "policy-grc-ace-verdict", &report.summary, None));
            let lines = report
                .probes
                .iter()
                .map(|probe| {
                    let tone = if probe.blocked {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    };
                    grid::Line::new(
                        format!("policy-grc-ace-probe-{}", probe.index),
                        vec![
                            grid::figure(&ink, (probe.index + 1).to_string()),
                            grid::figure(&ink, probe.status_code.to_string()),
                            grid::words(
                                &ink,
                                if probe.blocked { "Blocked" } else { "Passed" },
                                tone_ink(t, tone),
                            ),
                            grid::figure(&ink, format!("{} ms", probe.latency_ms)),
                            grid::words(
                                &ink,
                                probe
                                    .block_indicator
                                    .as_deref()
                                    .unwrap_or("No block indicator"),
                                ink.body,
                            ),
                            grid::figure(&ink, format!("#{}", probe.traffic_id)),
                        ],
                    )
                })
                .collect();
            scroll = scroll
                .child(table_head(cx, "policy-grc-ace-probes-head", "Probes"))
                .child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::num("Probe", 56.0),
                            grid::Col::num("Status", 64.0),
                            grid::Col::text("Result", 80.0),
                            grid::Col::num("Latency", 80.0).drops(2),
                            grid::Col::fill("Indicator", 160.0),
                            grid::Col::num("Traffic", 72.0).drops(1),
                        ],
                    )
                    .fit(rw)
                    .block("policy-grc-ace-probes", lines),
                );
        }
        None if !st.ace_running && st.ace_error.is_none() => {
            scroll = scroll.child(ui::empty_state(
                cx,
                "policy-grc-ace-empty",
                "No probe yet",
                Some(&format!(
                    "Fill in an in-scope endpoint and press Probe to check that the control blocks abuse. At most {MAX_ACE_REQUESTS} requests go out, through the workspace scope and pacer. Or fill the form with demo data for a local endpoint."
                )),
                Some(
                    ui::button(cx, "policy-grc-ace-demo", "Load demo data", Kind::Quiet)
                        .on_press(|s: &mut App, _| {
                            let idx = s.policy_grc.checks.ace_scenario_idx;
                            apply_ace_scenario_preset(s, idx);
                        })
                        .build(cx),
                ),
            ));
        }
        None => {}
    }
    let receipt = st.ace_report.as_ref().map(|r| r.receipt_blake3.clone());
    trailing.push(copy_button(
        cx,
        "policy-grc-ace-copy",
        "Copy BLAKE3 receipt",
        receipt,
        "Copied the abuse control receipt.",
    ));
    let result = result_region(
        cx,
        "policy-grc-ace-right",
        "Control check",
        trailing,
        scroll,
    );
    tool(app, cx, "policy-grc-ace-body", width, input, result)
}

// ---- Tab 3: Compliance & Maturity ---------------------------------------------------------
