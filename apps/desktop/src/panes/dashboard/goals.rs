//! The Goals and lessons sub-tab: one centred column of three grouped forms (task goals, the
//! staged lesson promotion gate, engagement lessons), each with what it holds under its form.

use agent::lesson_gate::LessonStage;
use weft::kit::Tone;
use weft::{Align, Cx, El, col, el, row};

use super::model::{LessonMode, is_lesson_receipt_verified, short_blake3, staged_lesson_counts};
use super::{
    OpenMenu, cycle_lesson_mode, placeholder, promote_staged_action, reject_staged_action,
    save_goal, save_lesson, stage_candidate_action, toggle_goal_proven, toggle_lesson_withdrawn,
};
use crate::App;
use ui::{self, FadeScroll, Kind, Size, Tokens, form, space, text as role};

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    if let Some(stand_in) = placeholder(app, cx, "goals") {
        return stand_in;
    }
    let tk = Tokens::of(cx.theme());
    // The width inside a group: the column, less the page's and the group's insets.
    let inner = (width - 2.0 * tk.inset).min(form::COLUMN_W) - 2.0 * tk.inset;
    let page = col().w_full().gap(space::LG).children([
        goals(app, cx, size, inner),
        gate(app, cx, size, inner),
        lessons(app, cx, size, inner),
    ]);
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "dashboard-goals-scroll", ui::Surface::Island)
        .child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::LG)
                .child(form::column("dashboard-goals-form", page)),
        )
}

fn input(
    cx: &Cx,
    key: &str,
    label: &str,
    value: &str,
    hint: &str,
    set: fn(&mut App, String),
) -> El<App> {
    form::field(
        cx,
        &format!("{key}-field"),
        label,
        ui::field(cx, key, label, value.to_string())
            .placeholder(hint)
            .on_change(move |app: &mut App, _, v| set(app, v))
            .build(cx)
            .w_full(),
    )
}

/// The buttons under a group's fields, at the end of their line.
fn submit(buttons: impl IntoIterator<Item = El<App>>) -> El<App> {
    row()
        .w_full()
        .gap(space::SM)
        .align(Align::Center)
        .child(el().grow(1.0))
        .children(buttons)
}

/// One thing a group holds: its status, its words, its actions; the actions go under the words
/// in a narrow pane.
fn item(
    size: Size,
    key: String,
    tags: Vec<El<App>>,
    words: El<App>,
    actions: Vec<El<App>>,
) -> El<App> {
    let head = row()
        .w_full()
        .min_w(0.0)
        .gap(space::SM)
        .align(Align::Start)
        .children(tags)
        .child(words.min_w(0.0).w(0.0).grow(1.0));
    let actions = row().shrink(0.0).gap(space::SM).children(actions);
    if size == Size::Compact {
        col()
            .key(key)
            .w_full()
            .gap(space::SM)
            .child(head)
            .child(row().w_full().child(el().grow(1.0)).child(actions))
    } else {
        row()
            .key(key)
            .w_full()
            .gap(space::SM)
            .align(Align::Start)
            .child(head.w(0.0).grow(1.0))
            .child(actions)
    }
}

/// An item's words: its name, then lines of detail.
fn words(t: &weft::Theme, title: &str, lines: Vec<String>) -> El<App> {
    let mut c = col().gap(space::XXS).child(
        role::body_strong(t, title)
            .tooltip(title.to_string())
            .min_w(0.0),
    );
    for l in lines.into_iter().filter(|l| !l.trim().is_empty()) {
        c = c.child(role::label(t, l.clone()).tooltip(l).min_w(0.0));
    }
    c
}

fn none_yet(cx: &Cx, key: &str, words: &str) -> El<App> {
    let t = cx.theme();
    role::body(t, words)
        .key(key)
        .color(t.colors.text_muted)
        .w_full()
}

fn goals(app: &App, cx: &Cx, size: Size, inner: f32) -> El<App> {
    let t = cx.theme();
    let d = &app.dashboard;
    let editing = d.editing_goal_id.is_some();
    let fields = form::grid(
        cx,
        inner,
        vec![
            (
                form::Width::Medium,
                input(
                    cx,
                    "dashboard-goal-title",
                    cx.text("dashboard.goal.field"),
                    &d.goal_title,
                    cx.text("dashboard.goal.field_hint"),
                    |app, v| app.dashboard.goal_title = v,
                ),
            ),
            (
                form::Width::Medium,
                input(
                    cx,
                    "dashboard-goal-constraint",
                    cx.text("dashboard.goal.constraint"),
                    &d.goal_constraint,
                    cx.text("dashboard.goal.constraint_hint"),
                    |app, v| app.dashboard.goal_constraint = v,
                ),
            ),
            (
                form::Width::Full,
                input(
                    cx,
                    "dashboard-goal-proof",
                    cx.text("dashboard.goal.proof_note"),
                    &d.goal_proof_note,
                    cx.text("dashboard.goal.proof_hint"),
                    |app, v| app.dashboard.goal_proof_note = v,
                ),
            ),
        ],
    );
    let mut actions = Vec::new();
    if editing {
        actions.push(
            ui::button(
                cx,
                "dashboard-goal-cancel",
                cx.text("ui.cancel"),
                Kind::Ghost,
            )
            .on_press(|app: &mut App, _| {
                app.dashboard.editing_goal_id = None;
                app.dashboard.goal_title.clear();
                app.dashboard.goal_constraint.clear();
                app.dashboard.goal_proof_note.clear();
            })
            .build(cx),
        );
    }
    actions.push(
        ui::button(
            cx,
            "dashboard-goal-save",
            cx.text(if editing {
                "dashboard.goal.update"
            } else {
                "dashboard.goal.add"
            }),
            Kind::Primary,
        )
        .on_press(|app: &mut App, _| save_goal(app))
        .build(cx),
    );
    let mut body = vec![fields, submit(actions)];
    if d.goals.is_empty() {
        body.push(none_yet(
            cx,
            "dashboard-goals-none",
            cx.text("dashboard.goal.none"),
        ));
    }
    for g in &d.goals {
        let proven = g.status.eq_ignore_ascii_case("proven");
        let (gid, edit) = (g.id.clone(), g.clone());
        body.push(item(
            size,
            format!("dashboard-goal-row-{}", g.id),
            vec![ui::tag(
                cx,
                cx.text(if proven {
                    "dashboard.goal.proven"
                } else {
                    "dashboard.goal.open"
                }),
                if proven { Tone::Success } else { Tone::Neutral },
            )],
            words(
                t,
                &g.title,
                vec![
                    g.constraint_rule.clone(),
                    if g.proof_note.trim().is_empty() {
                        String::new()
                    } else {
                        cx.format("dashboard.goal.proof", &[("note", &g.proof_note)])
                    },
                ],
            ),
            vec![
                ui::button(
                    cx,
                    &format!("dashboard-goal-edit-{}", g.id),
                    cx.text("ui.edit"),
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| {
                    app.dashboard.editing_goal_id = Some(edit.id.clone());
                    app.dashboard.goal_title = edit.title.clone();
                    app.dashboard.goal_constraint = edit.constraint_rule.clone();
                    app.dashboard.goal_proof_note = edit.proof_note.clone();
                })
                .build(cx),
                ui::button(
                    cx,
                    &format!("dashboard-goal-toggle-{}", g.id),
                    cx.text(if proven {
                        "dashboard.goal.reopen"
                    } else {
                        "dashboard.goal.mark_proven"
                    }),
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| toggle_goal_proven(app, gid.clone()))
                .build(cx),
            ],
        ));
    }
    form::group(
        cx,
        "dashboard-goals-section",
        cx.text("dashboard.goal.section"),
        Some(ui::info(
            cx,
            "dashboard-goals-info",
            cx.text("dashboard.goal.info"),
        )),
        body,
    )
}

fn gate(app: &App, cx: &Cx, size: Size, inner: f32) -> El<App> {
    let t = cx.theme();
    let d = &app.dashboard;
    let (pending, verified, rejected) = staged_lesson_counts(&d.staged_lessons);
    let fields = form::grid(
        cx,
        inner,
        vec![
            (
                form::Width::Medium,
                input(
                    cx,
                    "dashboard-staged-title",
                    cx.text("dashboard.gate.title"),
                    &d.staged_title,
                    cx.text("dashboard.staged.title_hint"),
                    |app, v| {
                        app.dashboard.staged_title = v;
                        app.dashboard.staged_gate_error = None;
                    },
                ),
            ),
            (
                form::Width::Medium,
                input(
                    cx,
                    "dashboard-staged-tags",
                    cx.text("dashboard.gate.tags"),
                    &d.staged_tags,
                    "idor, authz",
                    |app, v| {
                        app.dashboard.staged_tags = v;
                        app.dashboard.staged_gate_error = None;
                    },
                ),
            ),
            (
                form::Width::Full,
                input(
                    cx,
                    "dashboard-staged-body",
                    cx.text("dashboard.gate.guidance"),
                    &d.staged_body,
                    cx.text("dashboard.staged.body_hint"),
                    |app, v| {
                        app.dashboard.staged_body = v;
                        app.dashboard.staged_gate_error = None;
                    },
                ),
            ),
        ],
    );
    let mut body = vec![fields];
    if let Some(err) = &d.staged_gate_error {
        body.push(form::error(t, "dashboard-staged-error", err));
    }
    body.push(submit([ui::button(
        cx,
        "dashboard-staged-submit",
        cx.text("dashboard.staged.stage"),
        Kind::Quiet,
    )
    .on_press(|app: &mut App, _| stage_candidate_action(app))
    .build(cx)]));
    // What promoting or rejecting asks for, only while something waits for it.
    if pending > 0 {
        body.push(form::grid(
            cx,
            inner,
            vec![
                (
                    form::Width::Full,
                    input(
                        cx,
                        "dashboard-staged-evidence",
                        cx.text("dashboard.staged.digest"),
                        &d.staged_evidence,
                        cx.text("dashboard.staged.digest_hint"),
                        |app, v| {
                            app.dashboard.staged_evidence = v;
                            app.dashboard.review_error = None;
                        },
                    ),
                ),
                (
                    form::Width::Medium,
                    input(
                        cx,
                        "dashboard-staged-reviewer",
                        cx.text("dashboard.gate.reviewer"),
                        &d.staged_reviewer,
                        "operator",
                        |app, v| {
                            app.dashboard.staged_reviewer = v;
                            app.dashboard.review_error = None;
                        },
                    ),
                ),
                (
                    form::Width::Medium,
                    input(
                        cx,
                        "dashboard-staged-reject-reason",
                        cx.text("dashboard.gate.reason"),
                        &d.staged_reject_reason,
                        cx.text("dashboard.staged.reason_hint"),
                        |app, v| {
                            app.dashboard.staged_reject_reason = v;
                            app.dashboard.review_error = None;
                        },
                    ),
                ),
            ],
        ));
    }
    if let Some(err) = &d.review_error {
        body.push(form::error(t, "dashboard-review-error", err));
    }
    if d.staged_lessons.is_empty() {
        body.push(none_yet(
            cx,
            "dashboard-staged-none",
            cx.text("dashboard.staged.none"),
        ));
    }
    for lesson in &d.staged_lessons {
        let verified_ok = is_lesson_receipt_verified(lesson);
        let (stage_label, stage_tone) = match lesson.stage {
            LessonStage::Pending => ("dashboard.stage.pending", Tone::Warning),
            LessonStage::Verified if verified_ok => ("dashboard.stage.verified", Tone::Success),
            LessonStage::Verified => ("dashboard.stage.invalid", Tone::Danger),
            LessonStage::Rejected => ("dashboard.stage.rejected", Tone::Danger),
        };
        let mut lines = vec![lesson.body.clone()];
        if !lesson.tags.is_empty() {
            lines.push(cx.format(
                "dashboard.staged.tags_line",
                &[("tags", &lesson.tags.join(", "))],
            ));
        }
        if let Some(receipt) = &lesson.receipt {
            lines.push(cx.format(
                "dashboard.staged.receipt",
                &[
                    ("receipt", &short_blake3(&receipt.receipt_blake3)),
                    ("evidence", &short_blake3(&receipt.evidence_blake3)),
                    ("verifier", &receipt.verifier.canonical_label()),
                ],
            ));
        }
        if let Some(reason) = &lesson.rejection_reason {
            lines.push(cx.format("dashboard.staged.rejected_line", &[("reason", reason)]));
        }
        let mut actions = Vec::new();
        if lesson.stage == LessonStage::Pending {
            let (promote, reject) = (lesson.id.clone(), lesson.id.clone());
            actions.push(
                ui::button(
                    cx,
                    &format!("dashboard-staged-promote-{}", lesson.id),
                    cx.text("dashboard.staged.promote"),
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| promote_staged_action(app, promote.clone()))
                .build(cx),
            );
            actions.push(
                ui::button(
                    cx,
                    &format!("dashboard-staged-reject-{}", lesson.id),
                    cx.text("dashboard.staged.reject"),
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| reject_staged_action(app, reject.clone()))
                .build(cx),
            );
        }
        body.push(item(
            size,
            format!("dashboard-staged-row-{}", lesson.id),
            vec![ui::tag(cx, cx.text(stage_label), stage_tone)],
            words(t, &lesson.title, lines),
            actions,
        ));
    }
    body.insert(
        0,
        role::label(
            t,
            cx.format(
                "dashboard.staged.counts",
                &[
                    ("pending", &pending),
                    ("verified", &verified),
                    ("rejected", &rejected),
                ],
            ),
        )
        .key("dashboard-staged-counts")
        .color(t.colors.text_muted),
    );
    form::group(
        cx,
        "dashboard-staged-section",
        cx.text("dashboard.staged.section"),
        Some(ui::info(
            cx,
            "dashboard-staged-info",
            cx.text("dashboard.staged.info"),
        )),
        body,
    )
}

fn lessons(app: &App, cx: &Cx, size: Size, inner: f32) -> El<App> {
    let t = cx.theme();
    let d = &app.dashboard;
    let editing = d.editing_lesson_id.is_some();
    let mode_idx = LessonMode::ALL
        .iter()
        .position(|&m| m == d.lesson_mode)
        .unwrap_or(0);
    let mode_select = ui::select("dashboard-lesson-mode", cx.text("dashboard.lesson.mode"))
        .options(LessonMode::ALL.map(|m| cx.text(m.key())))
        .selected(Some(mode_idx))
        .open(d.open_menu == Some(OpenMenu::LessonMode))
        .on_open(|app: &mut App, open| {
            app.dashboard.open_menu = open.then_some(OpenMenu::LessonMode);
        })
        .on_choose(|app: &mut App, i| {
            if let Some(&m) = LessonMode::ALL.get(i) {
                app.dashboard.lesson_mode = m;
            }
        })
        .build(cx);
    let fields = form::grid(
        cx,
        inner,
        vec![
            (
                form::Width::Medium,
                input(
                    cx,
                    "dashboard-lesson-title",
                    cx.text("dashboard.lesson.field"),
                    &d.lesson_title,
                    cx.text("dashboard.lesson.title_hint"),
                    |app, v| app.dashboard.lesson_title = v,
                ),
            ),
            (
                form::Width::Medium,
                form::field(
                    cx,
                    "dashboard-lesson-mode-field",
                    cx.text("dashboard.lesson.mode"),
                    mode_select,
                ),
            ),
            (
                form::Width::Full,
                input(
                    cx,
                    "dashboard-lesson-body",
                    cx.text("dashboard.gate.guidance"),
                    &d.lesson_body,
                    cx.text("dashboard.lesson.body_hint"),
                    |app, v| app.dashboard.lesson_body = v,
                ),
            ),
        ],
    );
    let mut actions = Vec::new();
    if editing {
        actions.push(
            ui::button(
                cx,
                "dashboard-lesson-cancel",
                cx.text("ui.cancel"),
                Kind::Ghost,
            )
            .on_press(|app: &mut App, _| {
                app.dashboard.editing_lesson_id = None;
                app.dashboard.lesson_title.clear();
                app.dashboard.lesson_body.clear();
                app.dashboard.lesson_category.clear();
            })
            .build(cx),
        );
    }
    actions.push(
        ui::button(
            cx,
            "dashboard-lesson-save",
            cx.text(if editing {
                "dashboard.lesson.update"
            } else {
                "dashboard.lesson.save"
            }),
            Kind::Quiet,
        )
        .on_press(|app: &mut App, _| save_lesson(app))
        .build(cx),
    );
    let mut body = vec![fields, submit(actions)];
    if d.lessons.is_empty() {
        body.push(none_yet(
            cx,
            "dashboard-lessons-none",
            cx.text("dashboard.lesson.none"),
        ));
    }
    for l in &d.lessons {
        let mode = LessonMode::from_str_lossy(&l.mode);
        let mode_tone = match mode {
            LessonMode::Inject => Tone::Accent,
            LessonMode::Shadow => Tone::Warning,
            LessonMode::Off => Tone::Neutral,
        };
        let (lid_mode, lid_withdraw, edit) = (l.id.clone(), l.id.clone(), l.clone());
        let mut tags = vec![ui::tag(cx, cx.text(mode.key()), mode_tone)];
        if l.withdrawn {
            tags.push(ui::tag(
                cx,
                cx.text("dashboard.lesson.withdrawn"),
                Tone::Danger,
            ));
        }
        let next = cx.text(mode.next().key());
        body.push(item(
            size,
            format!("dashboard-lesson-row-{}", l.id),
            tags,
            words(t, &l.title, vec![l.lesson.clone()]),
            vec![
                ui::button(
                    cx,
                    &format!("dashboard-lesson-edit-{}", l.id),
                    cx.text("ui.edit"),
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| {
                    app.dashboard.editing_lesson_id = Some(edit.id.clone());
                    app.dashboard.lesson_title = edit.title.clone();
                    app.dashboard.lesson_body = edit.lesson.clone();
                    app.dashboard.lesson_category = edit.category.clone();
                    app.dashboard.lesson_mode = LessonMode::from_str_lossy(&edit.mode);
                })
                .build(cx),
                ui::button(
                    cx,
                    &format!("dashboard-lesson-mode-{}", l.id),
                    &cx.format("dashboard.lesson.set", &[("mode", &next.to_lowercase())]),
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| cycle_lesson_mode(app, lid_mode.clone()))
                .build(cx)
                .tooltip(cx.format("dashboard.lesson.switch", &[("mode", &next)])),
                ui::button(
                    cx,
                    &format!("dashboard-lesson-withdraw-{}", l.id),
                    cx.text(if l.withdrawn {
                        "dashboard.lesson.restore"
                    } else {
                        "dashboard.lesson.withdraw"
                    }),
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| {
                    toggle_lesson_withdrawn(app, lid_withdraw.clone())
                })
                .build(cx),
            ],
        ));
    }
    form::group(
        cx,
        "dashboard-lessons-section",
        cx.text("dashboard.lesson.section"),
        Some(ui::info(
            cx,
            "dashboard-lessons-info",
            cx.text("dashboard.lesson.info"),
        )),
        body,
    )
}
