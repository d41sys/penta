//! IR tabletop (NIST SP 800-61r3).

use super::*;

/// What the tabletop holds: the scenarios Penta ships, and the session being played.
pub(super) struct State {
    pub(super) scenarios: Vec<TabletopScenario>,
    pub(super) scenario_idx: usize,
    pub(super) scenario_open: bool,
    pub(super) session: Option<TabletopSession>,
    pub(super) selected_choice: Option<String>,
    pub(super) rationale_input: String,
    pub(super) aar: Option<TabletopAfterActionReport>,
    pub(super) error: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            scenarios: builtin_tabletop_scenarios(),
            scenario_idx: 0,
            scenario_open: false,
            session: None,
            selected_choice: None,
            rationale_input: String::new(),
            aar: None,
            error: None,
        }
    }
}

fn start_tabletop_scenario_action(app: &mut App, scenario_idx: usize, notify: bool) {
    let Some(scenario) = app
        .blue_crypto
        .tabletop
        .scenarios
        .get(scenario_idx)
        .cloned()
    else {
        return;
    };
    match TabletopSession::start(&scenario.id) {
        Ok(session) => {
            let first_choice = session
                .current_inject()
                .and_then(|inj| inj.choices.first())
                .map(|c| c.id.clone());
            app.blue_crypto.tabletop.scenario_idx = scenario_idx;
            app.blue_crypto.tabletop.scenario_open = false;
            app.blue_crypto.tabletop.session = Some(session);
            app.blue_crypto.tabletop.selected_choice = first_choice;
            app.blue_crypto.tabletop.rationale_input.clear();
            app.blue_crypto.tabletop.aar = None;
            app.blue_crypto.tabletop.error = None;
            if notify {
                app.toast(
                    Tone::Success,
                    app.format("blue_crypto.tt.started", &[("title", &scenario.title)]),
                );
            }
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.tabletop.error = Some(msg.clone());
            if notify {
                app.toast(Tone::Danger, msg);
            }
        }
    }
}

fn advance_tabletop_action(app: &mut App) {
    let Some(choice_id) = app.blue_crypto.tabletop.selected_choice.clone() else {
        app.toast(Tone::Warning, app.text("blue_crypto.tt.select_first"));
        return;
    };
    let rationale = app.blue_crypto.tabletop.rationale_input.clone();
    let Some(session) = app.blue_crypto.tabletop.session.as_mut() else {
        app.toast(Tone::Warning, app.text("blue_crypto.tt.start_first"));
        return;
    };
    match session.advance(&choice_id, &rationale) {
        Ok(eval) => {
            let earned = eval.earned_points;
            let max = eval.max_points;
            let next_choice = session
                .current_inject()
                .and_then(|inj| inj.choices.first())
                .map(|c| c.id.clone());
            let completed = session.is_complete();
            app.blue_crypto.tabletop.selected_choice = next_choice;
            app.blue_crypto.tabletop.rationale_input.clear();
            app.blue_crypto.tabletop.error = None;
            let said = if completed {
                "blue_crypto.tt.final_recorded"
            } else {
                "blue_crypto.tt.inject_scored"
            };
            app.toast(
                Tone::Success,
                app.format(said, &[("earned", &earned), ("max", &max)]),
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.tabletop.error = Some(msg.clone());
            app.toast(
                Tone::Danger,
                app.format("blue_crypto.tt.advance_error", &[("error", &msg)]),
            );
        }
    }
}

fn finalize_tabletop_action(app: &mut App) {
    let Some(session) = app.blue_crypto.tabletop.session.as_ref() else {
        return;
    };
    match session.finalize() {
        Ok(aar) => {
            let score = aar.score;
            let grade = aar.grade;
            app.blue_crypto.tabletop.aar = Some(aar);
            app.blue_crypto.tabletop.error = None;
            app.toast(
                Tone::Success,
                app.format(
                    "blue_crypto.tt.finalized",
                    &[("score", &score), ("grade", &grade)],
                ),
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.tabletop.error = Some(msg.clone());
            app.toast(Tone::Warning, msg);
        }
    }
}

// ---- Tab 4: IR Tabletop Simulator (NIST SP 800-61r3) --------------------------------------

fn tabletop_scenario_short_label(cx: &Cx, scenario: &TabletopScenario) -> String {
    let key = match scenario.id.as_str() {
        "ransomware-ad-compromise" => "blue_crypto.tt.ransomware",
        "oauth-supply-chain-token-leak" => "blue_crypto.tt.oauth_leak",
        "cloud-iam-escalation" => "blue_crypto.tt.iam_pivot",
        "genai-prompt-injection-exfil" => "blue_crypto.tt.genai_exfil",
        _ => return truncate_chars(&scenario.title, 28),
    };
    cx.text(key).to_string()
}

/// The scenario, restarting it, and the step the exercise is at.
pub(super) fn header_tools(
    app: &App,
    cx: &Cx,
    tools: ui::HeaderTools<App>,
) -> ui::HeaderTools<App> {
    let st = &app.blue_crypto.tabletop;
    let titles: Vec<String> = st
        .scenarios
        .iter()
        .map(|s| tabletop_scenario_short_label(cx, s))
        .collect();
    let title_refs: Vec<&str> = titles.iter().map(String::as_str).collect();
    let width = select_w(cx.theme(), &title_refs, 220.0);
    let scenario_select = ui::select(
        "blue-crypto-tt-scenario",
        cx.text("blue_crypto.tt.scenario"),
    )
    .options(titles.iter().cloned())
    .selected(Some(st.scenario_idx))
    .open(st.scenario_open)
    .on_open(|s: &mut App, open| s.blue_crypto.tabletop.scenario_open = open)
    .on_choose(|s, idx| start_tabletop_scenario_action(s, idx, true))
    .max_w(220.0)
    .chrome()
    .build(cx);
    let tools = tools.control(scenario_select, width);
    let scenario_idx = st.scenario_idx;
    let Some(session) = &st.session else {
        return tools.primary(
            "blue-crypto-tt-start",
            cx.text("blue_crypto.tt.start"),
            Some(Builtin::Play),
            false,
            move |s, _| start_tabletop_scenario_action(s, scenario_idx, true),
        );
    };
    let tools = tools.tool(
        "blue-crypto-tt-restart",
        cx.text("blue_crypto.tt.restart"),
        Builtin::Refresh,
        false,
        move |s, _| start_tabletop_scenario_action(s, scenario_idx, true),
    );
    if session.is_complete() {
        tools.primary(
            "blue-crypto-tt-finalize",
            cx.text("blue_crypto.tt.finalize"),
            Some(Builtin::Check),
            false,
            |s, _| finalize_tabletop_action(s),
        )
    } else {
        tools.primary(
            "blue-crypto-tt-submit",
            cx.text("blue_crypto.tt.submit"),
            Some(Builtin::Play),
            false,
            |s, _| advance_tabletop_action(s),
        )
    }
}

pub(super) fn view_tabletop_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.blue_crypto.tabletop;
    if st.session.is_none() && st.aar.is_none() && st.error.is_none() {
        return ui::empty_state(
            cx,
            "blue-crypto-tt-idle",
            cx.text("blue_crypto.tt.idle"),
            Some(cx.text("blue_crypto.tt.idle_help")),
            None,
        );
    }

    let mut body = col().w_full().grow(1.0).h(0.0).fade_scroll_y(
        cx,
        "blue-crypto-tt-left-scroll",
        ui::Surface::Island,
    );
    if let Some(err) = &st.error {
        body = body.child(ui::tool::failed(
            cx,
            "blue-crypto-tt-error",
            err,
            |s: &mut App, _| advance_tabletop_action(s),
        ));
    }
    if let Some(session) = &st.session {
        let scenario = session.scenario();
        let total = scenario.injects.len();
        let done = session.evaluations().len().min(total);
        body = body
            .child(detail(
                cx,
                "blue-crypto-tt-scenario-detail",
                &scenario.title,
                &[("", &scenario.summary)],
            ))
            .child(summary(
                cx,
                "blue-crypto-tt-scenario-facts",
                [
                    (
                        cx.text("blue_crypto.tt.difficulty"),
                        ui::text::capitalize(scenario.difficulty.as_str()),
                        Tone::Neutral,
                    ),
                    (
                        cx.text("blue_crypto.tt.inject"),
                        cx.format(
                            "blue_crypto.cti.of",
                            &[("detected", &done), ("total", &total)],
                        ),
                        Tone::Neutral,
                    ),
                    (
                        cx.text("blue_crypto.cti.techniques"),
                        scenario.attack_techniques.join(", "),
                        Tone::Neutral,
                    ),
                ],
            ));
        match session.current_inject() {
            Some(inject) => {
                body = body
                    .child(
                        col()
                            .key("blue-crypto-tt-inject")
                            .w_full()
                            .shrink(0.0)
                            .child(detail(
                                cx,
                                "blue-crypto-tt-inject-detail",
                                &format!("{}. {}", inject.sequence, inject.title),
                                &[("", &inject.narrative)],
                            ))
                            .child(summary(
                                cx,
                                "blue-crypto-tt-inject-facts",
                                [
                                    (
                                        cx.text("blue_crypto.tt.phase"),
                                        inject.phase.as_str().to_string(),
                                        Tone::Neutral,
                                    ),
                                    (
                                        cx.text("blue_crypto.tt.at"),
                                        format!("T+{} min", inject.timestamp_offset_mins),
                                        Tone::Neutral,
                                    ),
                                    (
                                        cx.text("blue_crypto.tt.worth"),
                                        cx.format(
                                            "blue_crypto.tt.points_worth",
                                            &[("count", &inject.max_points())],
                                        ),
                                        Tone::Neutral,
                                    ),
                                ],
                            ))
                            .children((!inject.artifacts.is_empty()).then(|| {
                                preview(
                                    cx,
                                    "blue-crypto-tt-artifacts",
                                    &inject.artifacts.join("\n"),
                                )
                            })),
                    )
                    .child(ui::section_header(
                        cx,
                        "blue-crypto-tt-choices-head",
                        cx.text("blue_crypto.tt.response"),
                        std::iter::empty::<El<App>>(),
                    ));
                let mut choices = col().key("blue-crypto-tt-choices").w_full().shrink(0.0);
                for (idx, choice) in inject.choices.iter().enumerate() {
                    let selected = st.selected_choice.as_deref() == Some(choice.id.as_str());
                    let id = choice.id.clone();
                    let mut line = col()
                        .key(format!("blue-crypto-tt-choice-{idx}"))
                        .role(Role::Radio)
                        .label(choice.label.clone())
                        .checked(selected)
                        .w_full()
                        .pad_xy(tk.inset, tk.gap)
                        .gap(space::XXS)
                        .align(Align::Start)
                        .cursor(Cursor::Pointer)
                        .hover_fill(if selected {
                            ui::color::selection(t)
                        } else {
                            ui::color::hover(t)
                        })
                        .on_press(move |s: &mut App| {
                            s.blue_crypto.tabletop.selected_choice = Some(id.clone());
                        })
                        .child(
                            ui::text::body_strong(t, choice.label.as_str())
                                .min_w(0.0)
                                .tooltip(choice.label.clone()),
                        )
                        .child(
                            ui::text::body(t, choice.description.as_str())
                                .color(t.colors.text_muted),
                        );
                    if selected {
                        line = line.fill(ui::color::selection(t));
                    }
                    choices = choices.child(line);
                }
                body = body.child(choices).child(
                    col().w_full().shrink(0.0).pad_xy(tk.inset, tk.block).child(
                        ui::text_area(
                            "blue-crypto-tt-rationale",
                            cx.text("blue_crypto.tt.rationale"),
                            st.rationale_input.clone(),
                        )
                        .placeholder(cx.text("blue_crypto.tt.rationale_hint"))
                        .min_height(96.0)
                        .on_change(|s: &mut App, _, v| {
                            s.blue_crypto.tabletop.rationale_input = v;
                        })
                        .build(cx),
                    ),
                );
            }
            None => {
                body = body.child(note(
                    cx,
                    "blue-crypto-tt-complete-banner",
                    cx.text("blue_crypto.tt.complete"),
                    None,
                ));
            }
        }
    }
    let input = input_part(cx, "blue-crypto-tt-left", [body]);

    tool(
        app,
        cx,
        "blue-crypto-tt-body",
        width,
        input,
        tabletop_report(app, cx, app.blue_crypto.splits.result_w(width)),
    )
}

/// The exercise's score: the figures, each phase's points, the missed controls, the decisions
/// so far and, once finalized, the after-action report.
fn tabletop_report(app: &App, cx: &Cx, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let st = &app.blue_crypto.tabletop;
    let mut scroll = result_scroll(cx, "blue-crypto-tt-right-scroll");
    if let Some(session) = &st.session {
        let earned: u32 = session.evaluations().iter().map(|e| e.earned_points).sum();
        let max_so_far: u32 = session.evaluations().iter().map(|e| e.max_points).sum();
        let pct: u8 = if max_so_far == 0 {
            0
        } else {
            let v = (u64::from(earned) * 100 + u64::from(max_so_far) / 2) / u64::from(max_so_far);
            u8::try_from(v.min(100)).unwrap_or(100)
        };
        let phases = st.aar.as_ref().map_or_else(
            || live_phase_breakdown(session),
            |a| a.phase_breakdown.clone(),
        );
        let missed = st.aar.as_ref().map_or_else(
            || live_missed_controls(session),
            |a| a.missed_controls.clone(),
        );
        scroll = scroll.child(summary(
            cx,
            "blue-crypto-tt-metrics",
            [
                (
                    cx.text("blue_crypto.cti.score"),
                    format!("{pct}%"),
                    if max_so_far == 0 {
                        Tone::Neutral
                    } else if pct >= 75 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                (
                    cx.text("blue_crypto.tt.points"),
                    cx.format(
                        "blue_crypto.cti.of",
                        &[("detected", &earned), ("total", &max_so_far)],
                    ),
                    Tone::Neutral,
                ),
                (
                    cx.text("blue_crypto.tt.injects"),
                    cx.format(
                        "blue_crypto.cti.of",
                        &[
                            ("detected", &session.evaluations().len()),
                            ("total", &session.scenario().injects.len()),
                        ],
                    ),
                    Tone::Neutral,
                ),
                (
                    cx.text("blue_crypto.tt.missed"),
                    missed.len().to_string(),
                    if missed.is_empty() {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
            ],
        ));
        let lines = phases
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let tone = if p.inject_count == 0 {
                    Tone::Neutral
                } else if p.score_percent >= 75 {
                    Tone::Success
                } else {
                    Tone::Warning
                };
                grid::Line::new(
                    format!("blue-crypto-tt-phase-{idx}"),
                    vec![
                        grid::words(&ink, p.phase.to_string(), ink.body),
                        grid::figure(&ink, p.inject_count.to_string()),
                        grid::figure(
                            &ink,
                            cx.format(
                                "blue_crypto.cti.of",
                                &[("detected", &p.earned_points), ("total", &p.max_points)],
                            ),
                        ),
                        grid::data(
                            &grid::Ink::of(cx.theme()),
                            format!("{}%", p.score_percent),
                            tone_ink(cx.theme(), tone),
                        )
                        .text_align(TextAlign::End),
                    ],
                )
            })
            .collect();
        scroll = scroll
            .child(ui::section_header(
                cx,
                "blue-crypto-tt-phases-head",
                cx.text("blue_crypto.tt.phases"),
                std::iter::empty::<El<App>>(),
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::fill(cx.text("blue_crypto.tt.phase"), 160.0),
                        grid::Col::num(cx.text("blue_crypto.tt.injects"), 72.0),
                        grid::Col::num(cx.text("blue_crypto.tt.points"), 96.0),
                        grid::Col::num(cx.text("blue_crypto.cti.score"), 72.0),
                    ],
                )
                .fit(width)
                .block("blue-crypto-tt-phases", lines),
            )
            .child(ui::section_header(
                cx,
                "blue-crypto-tt-missed-head",
                cx.text("blue_crypto.tt.missed"),
                std::iter::empty::<El<App>>(),
            ));
        scroll = if missed.is_empty() {
            scroll.child(note(
                cx,
                "blue-crypto-tt-missed",
                cx.text("blue_crypto.tt.none_missed"),
                None,
            ))
        } else {
            scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[grid::Col::fill(cx.text("blue_crypto.tt.control"), 160.0)],
                )
                .fit(width)
                .block(
                    "blue-crypto-tt-missed",
                    missed
                        .iter()
                        .enumerate()
                        .map(|(idx, c)| {
                            grid::Line::new(
                                format!("blue-crypto-tt-missed-{idx}"),
                                vec![grid::words(&ink, c.as_str(), ink.body)],
                            )
                        })
                        .collect(),
                ),
            )
        };
        if !session.evaluations().is_empty() {
            let lines = session
                .evaluations()
                .iter()
                .enumerate()
                .map(|(idx, ev)| {
                    let tone = if u64::from(ev.earned_points) * 4 >= u64::from(ev.max_points) * 3 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    };
                    grid::Line::new(
                        format!("blue-crypto-tt-eval-{idx}"),
                        vec![
                            grid::words(&ink, ev.phase.to_string(), ink.body),
                            grid::words(
                                &ink,
                                format!("{}. {}", ev.selected_choice_label, ev.feedback),
                                ink.body,
                            ),
                            grid::data(
                                &grid::Ink::of(cx.theme()),
                                cx.format(
                                    "blue_crypto.cti.of",
                                    &[("detected", &ev.earned_points), ("total", &ev.max_points)],
                                ),
                                tone_ink(cx.theme(), tone),
                            )
                            .text_align(TextAlign::End),
                            grid::figure(&ink, format!("+{}", ev.rubric_points)),
                        ],
                    )
                })
                .collect();
            scroll = scroll
                .child(ui::section_header(
                    cx,
                    "blue-crypto-tt-evals-head",
                    cx.text("blue_crypto.tt.decisions"),
                    std::iter::empty::<El<App>>(),
                ))
                .child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text(cx.text("blue_crypto.tt.phase"), 120.0).drops(2),
                            grid::Col::fill(cx.text("blue_crypto.tt.decision"), 160.0),
                            grid::Col::num(cx.text("blue_crypto.tt.points"), 80.0),
                            grid::Col::num(cx.text("blue_crypto.tt.rubric"), 64.0).drops(1),
                        ],
                    )
                    .fit(width)
                    .block("blue-crypto-tt-evals", lines),
                );
        }
    } else {
        scroll = scroll.child(note(
            cx,
            "blue-crypto-tt-score-idle",
            cx.text("blue_crypto.tt.score_idle"),
            None,
        ));
    }

    if let Some(aar) = &st.aar {
        let md = aar.export_markdown();
        let copy = md.clone();
        scroll = scroll
            .child(ui::section_header(
                cx,
                "blue-crypto-tt-aar-head",
                cx.text("blue_crypto.tt.aar"),
                [
                    ui::tag(
                        cx,
                        cx.format(
                            "blue_crypto.tt.aar_score",
                            &[("score", &aar.score), ("grade", &aar.grade)],
                        ),
                        Tone::Neutral,
                    ),
                    ui::icon_button(
                        cx,
                        "blue-crypto-tt-copy-aar",
                        cx.text("blue_crypto.tt.copy_md"),
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        s.toast(Tone::Success, s.text("blue_crypto.tt.copied"));
                    })
                    .build(cx),
                ],
            ))
            .child(preview(cx, "blue-crypto-tt-aar", &md));
    }

    col()
        .key("blue-crypto-tt-right")
        .w_full()
        .h_full()
        .child(ui::section_header(
            cx,
            "blue-crypto-tt-right-head",
            cx.text("blue_crypto.cti.score"),
            std::iter::empty::<El<App>>(),
        ))
        .child(scroll)
}
