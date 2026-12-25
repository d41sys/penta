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
                    format!("Started tabletop scenario: {}.", scenario.title),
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
        app.toast(Tone::Warning, "Select a response choice before advancing.");
        return;
    };
    let rationale = app.blue_crypto.tabletop.rationale_input.clone();
    let Some(session) = app.blue_crypto.tabletop.session.as_mut() else {
        app.toast(Tone::Warning, "Start a tabletop scenario first.");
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
            app.toast(
                Tone::Success,
                if completed {
                    format!("Recorded final decision ({earned}/{max} pts). Ready to finalize AAR.")
                } else {
                    format!("Inject scored {earned}/{max} pts; advanced to next inject.")
                },
            );
        }
        Err(err) => {
            let msg = err.to_string();
            app.blue_crypto.tabletop.error = Some(msg.clone());
            app.toast(Tone::Danger, format!("Tabletop advance error: {msg}"));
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
                format!("Finalized NIST SP 800-61r3 AAR: {score}/100 ({grade})."),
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

fn tabletop_scenario_short_label(scenario: &TabletopScenario) -> String {
    match scenario.id.as_str() {
        "ransomware-ad-compromise" => "Ransomware and AD takeover".to_string(),
        "oauth-supply-chain-token-leak" => "OAuth supply-chain leak".to_string(),
        "cloud-iam-escalation" => "Cloud IAM privilege pivot".to_string(),
        "genai-prompt-injection-exfil" => "GenAI prompt exfiltration".to_string(),
        _ => truncate_chars(&scenario.title, 28),
    }
}

pub(super) fn view_tabletop_tab(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let st = &app.blue_crypto.tabletop;

    let titles: Vec<String> = st
        .scenarios
        .iter()
        .map(tabletop_scenario_short_label)
        .collect();
    let title_refs: Vec<&str> = titles.iter().map(String::as_str).collect();
    let scenario_select = ui::select("blue-crypto-tt-scenario", "Scenario")
        .options(titles.iter().cloned())
        .selected(Some(st.scenario_idx))
        .open(st.scenario_open)
        .on_open(|s: &mut App, open| s.blue_crypto.tabletop.scenario_open = open)
        .on_choose(|s, idx| start_tabletop_scenario_action(s, idx, true));
    let complete = st
        .session
        .as_ref()
        .is_some_and(TabletopSession::is_complete);
    let scenario_idx = st.scenario_idx;
    let mut bar = ui::toolbar("blue-crypto-tt-bar", app.blue_crypto.splits.input_w(width))
        .start(select_item(
            cx,
            scenario_select.max_w(220.0).build(cx),
            &title_refs,
            220.0,
        ))
        .end(
            Item::new(
                ui::button(cx, "blue-crypto-tt-restart", "Restart", Kind::Quiet)
                    .on_press(move |s: &mut App, _| {
                        start_tabletop_scenario_action(s, scenario_idx, true);
                    })
                    .build(cx),
                ui::control_w(t, "Restart", false),
            )
            .fold(
                1,
                MenuOption::new("Restart").on_press(move |s: &mut App, _| {
                    start_tabletop_scenario_action(s, scenario_idx, true);
                }),
            ),
        );
    bar = if complete {
        bar.end(Item::new(
            ui::button(cx, "blue-crypto-tt-finalize", "Finalize", Kind::Primary)
                .icon(Builtin::Check)
                .on_press(|s: &mut App, _| finalize_tabletop_action(s))
                .build(cx),
            ui::control_w(t, "Finalize", true),
        ))
    } else if st.session.is_some() {
        bar.end(run_item(
            cx,
            "blue-crypto-tt-submit",
            "Submit",
            advance_tabletop_action,
        ))
    } else {
        bar
    };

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
    match &st.session {
        Some(session) => {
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
                            "Difficulty",
                            ui::text::capitalize(scenario.difficulty.as_str()),
                            Tone::Neutral,
                        ),
                        ("Inject", format!("{done} of {total}"), Tone::Neutral),
                        (
                            "Techniques",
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
                                        ("Phase", inject.phase.as_str().to_string(), Tone::Neutral),
                                        (
                                            "At",
                                            format!("T+{} min", inject.timestamp_offset_mins),
                                            Tone::Neutral,
                                        ),
                                        (
                                            "Worth",
                                            format!("{} points", inject.max_points()),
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
                            "Response",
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
                                "Rationale",
                                st.rationale_input.clone(),
                            )
                            .placeholder(
                                "Rationale: controls, containment, evidence and communications…",
                            )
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
                        "Every inject is answered. Finalize to write the after-action report.",
                        None,
                    ));
                }
            }
        }
        None => {
            body = body.child(ui::empty_state(
                cx,
                "blue-crypto-tt-idle",
                "No exercise running",
                Some("Choose a scenario, then start. Each inject asks for a decision and a rationale, and the score follows the NIST SP 800-61r3 phases."),
                Some(
                    ui::button(cx, "blue-crypto-tt-start", "Start the exercise", Kind::Primary)
                        .on_press(move |s: &mut App, _| {
                            start_tabletop_scenario_action(s, scenario_idx, true);
                        })
                        .build(cx),
                ),
            ));
        }
    }
    let input = region("blue-crypto-tt-left", t, bar.build(app, cx), [body]);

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
                    "Score",
                    format!("{pct}%"),
                    if max_so_far == 0 {
                        Tone::Neutral
                    } else if pct >= 75 {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                ),
                ("Points", format!("{earned} of {max_so_far}"), Tone::Neutral),
                (
                    "Injects",
                    format!(
                        "{} of {}",
                        session.evaluations().len(),
                        session.scenario().injects.len()
                    ),
                    Tone::Neutral,
                ),
                (
                    "Missed controls",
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
                        grid::figure(&ink, format!("{} of {}", p.earned_points, p.max_points)),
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
                "Phases",
                std::iter::empty::<El<App>>(),
            ))
            .child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[
                        grid::Col::fill("Phase", 160.0),
                        grid::Col::num("Injects", 72.0),
                        grid::Col::num("Points", 96.0),
                        grid::Col::num("Score", 72.0),
                    ],
                )
                .fit(width)
                .block("blue-crypto-tt-phases", lines),
            )
            .child(ui::section_header(
                cx,
                "blue-crypto-tt-missed-head",
                "Missed controls",
                std::iter::empty::<El<App>>(),
            ));
        scroll = if missed.is_empty() {
            scroll.child(note(
                cx,
                "blue-crypto-tt-missed",
                "No control missed so far.",
                None,
            ))
        } else {
            scroll.child(
                grid::Table::new(
                    &grid::Ink::of(cx.theme()),
                    &[grid::Col::fill("Control", 160.0)],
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
                                format!("{} of {}", ev.earned_points, ev.max_points),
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
                    "Decisions",
                    std::iter::empty::<El<App>>(),
                ))
                .child(
                    grid::Table::new(
                        &grid::Ink::of(cx.theme()),
                        &[
                            grid::Col::text("Phase", 120.0).drops(2),
                            grid::Col::fill("Decision", 160.0),
                            grid::Col::num("Points", 80.0),
                            grid::Col::num("Rubric", 64.0).drops(1),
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
            "The score appears once a scenario is running.",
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
                "After-action report",
                [
                    ui::tag(
                        cx,
                        format!("{} of 100, grade {}", aar.score, aar.grade),
                        Tone::Neutral,
                    ),
                    ui::icon_button(
                        cx,
                        "blue-crypto-tt-copy-aar",
                        "Copy report as Markdown",
                        Builtin::Copy,
                    )
                    .on_press(move |s: &mut App, act: &mut Act| {
                        act.copy(copy.clone());
                        s.toast(Tone::Success, "Copied the after-action report.");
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
            "Score",
            std::iter::empty::<El<App>>(),
        ))
        .child(scroll)
}
