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
                    "Goal",
                    &d.goal_title,
                    "Verify tenant isolation",
                    |app, v| app.dashboard.goal_title = v,
                ),
            ),
            (
                form::Width::Medium,
                input(
                    cx,
                    "dashboard-goal-constraint",
                    "Constraint",
                    &d.goal_constraint,
                    "Read-only probes",
                    |app, v| app.dashboard.goal_constraint = v,
                ),
            ),
            (
                form::Width::Full,
                input(
                    cx,
                    "dashboard-goal-proof",
                    "Proof note",
                    &d.goal_proof_note,
                    "What proves it",
                    |app, v| app.dashboard.goal_proof_note = v,
                ),
            ),
        ],
    );
    let mut actions = Vec::new();
    if editing {
        actions.push(
            ui::button(cx, "dashboard-goal-cancel", "Cancel", Kind::Ghost)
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
            if editing { "Update goal" } else { "Add goal" },
            Kind::Primary,
        )
        .on_press(|app: &mut App, _| save_goal(app))
        .build(cx),
    );
    let mut body = vec![fields, submit(actions)];
    if d.goals.is_empty() {
        body.push(none_yet(cx, "dashboard-goals-none", "No goals yet."));
    }
    for g in &d.goals {
        let proven = g.status.eq_ignore_ascii_case("proven");
        let (gid, edit) = (g.id.clone(), g.clone());
        body.push(item(
            size,
            format!("dashboard-goal-row-{}", g.id),
            vec![ui::tag(
                cx,
                if proven { "Proven" } else { "Open" },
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
                        format!("Proof: {}", g.proof_note)
                    },
                ],
            ),
            vec![
                ui::button(
                    cx,
                    &format!("dashboard-goal-edit-{}", g.id),
                    "Edit",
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
                    if proven { "Reopen" } else { "Mark proven" },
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
        "Task goals",
        Some(ui::info(
            cx,
            "dashboard-goals-info",
            "What the assessment must prove, and the rule it works within. Each goal is proven or open.",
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
                    "Candidate title",
                    &d.staged_title,
                    "Check tenant IDs",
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
                    "Tags",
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
                    "Guidance",
                    &d.staged_body,
                    "The reusable lesson",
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
        "Stage",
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
                        "Evidence digest (BLAKE3)",
                        &d.staged_evidence,
                        "64 hex characters",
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
                        "Reviewer",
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
                        "Rejection reason",
                        &d.staged_reject_reason,
                        "Only when rejecting",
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
        body.push(none_yet(cx, "dashboard-staged-none", "No candidates yet."));
    }
    for lesson in &d.staged_lessons {
        let verified_ok = is_lesson_receipt_verified(lesson);
        let (stage_label, stage_tone) = match lesson.stage {
            LessonStage::Pending => ("Pending", Tone::Warning),
            LessonStage::Verified if verified_ok => ("Verified", Tone::Success),
            LessonStage::Verified => ("Receipt invalid", Tone::Danger),
            LessonStage::Rejected => ("Rejected", Tone::Danger),
        };
        let mut lines = vec![lesson.body.clone()];
        if !lesson.tags.is_empty() {
            lines.push(format!("Tags: {}", lesson.tags.join(", ")));
        }
        if let Some(receipt) = &lesson.receipt {
            lines.push(format!(
                "Receipt {}, evidence {}, verified by {}",
                short_blake3(&receipt.receipt_blake3),
                short_blake3(&receipt.evidence_blake3),
                receipt.verifier.canonical_label()
            ));
        }
        if let Some(reason) = &lesson.rejection_reason {
            lines.push(format!("Rejected: {reason}"));
        }
        let mut actions = Vec::new();
        if lesson.stage == LessonStage::Pending {
            let (promote, reject) = (lesson.id.clone(), lesson.id.clone());
            actions.push(
                ui::button(
                    cx,
                    &format!("dashboard-staged-promote-{}", lesson.id),
                    "Promote",
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| promote_staged_action(app, promote.clone()))
                .build(cx),
            );
            actions.push(
                ui::button(
                    cx,
                    &format!("dashboard-staged-reject-{}", lesson.id),
                    "Reject",
                    Kind::Ghost,
                )
                .on_press(move |app: &mut App, _| reject_staged_action(app, reject.clone()))
                .build(cx),
            );
        }
        body.push(item(
            size,
            format!("dashboard-staged-row-{}", lesson.id),
            vec![ui::tag(cx, stage_label, stage_tone)],
            words(t, &lesson.title, lines),
            actions,
        ));
    }
    body.insert(
        0,
        role::label(
            t,
            format!("{pending} pending, {verified} verified, {rejected} rejected"),
        )
        .key("dashboard-staged-counts")
        .color(t.colors.text_muted),
    );
    form::group(
        cx,
        "dashboard-staged-section",
        "Lesson promotion gate",
        Some(ui::info(
            cx,
            "dashboard-staged-info",
            "Stage a candidate, then promote it with an evidence digest or reject it with a reason.",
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
    let mode_select = ui::select("dashboard-lesson-mode", "Mode")
        .options(LessonMode::ALL.map(LessonMode::label))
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
                    "Lesson",
                    &d.lesson_title,
                    "Lesson title",
                    |app, v| app.dashboard.lesson_title = v,
                ),
            ),
            (
                form::Width::Medium,
                form::field(cx, "dashboard-lesson-mode-field", "Mode", mode_select),
            ),
            (
                form::Width::Full,
                input(
                    cx,
                    "dashboard-lesson-body",
                    "Guidance",
                    &d.lesson_body,
                    "Injected into autonomous prompts",
                    |app, v| app.dashboard.lesson_body = v,
                ),
            ),
        ],
    );
    let mut actions = Vec::new();
    if editing {
        actions.push(
            ui::button(cx, "dashboard-lesson-cancel", "Cancel", Kind::Ghost)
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
            if editing {
                "Update lesson"
            } else {
                "Save lesson"
            },
            Kind::Quiet,
        )
        .on_press(|app: &mut App, _| save_lesson(app))
        .build(cx),
    );
    let mut body = vec![fields, submit(actions)];
    if d.lessons.is_empty() {
        body.push(none_yet(cx, "dashboard-lessons-none", "No lessons yet."));
    }
    for l in &d.lessons {
        let mode = LessonMode::from_str_lossy(&l.mode);
        let mode_tone = match mode {
            LessonMode::Inject => Tone::Accent,
            LessonMode::Shadow => Tone::Warning,
            LessonMode::Off => Tone::Neutral,
        };
        let (lid_mode, lid_withdraw, edit) = (l.id.clone(), l.id.clone(), l.clone());
        let mut tags = vec![ui::tag(cx, mode.label(), mode_tone)];
        if l.withdrawn {
            tags.push(ui::tag(cx, "Withdrawn", Tone::Danger));
        }
        body.push(item(
            size,
            format!("dashboard-lesson-row-{}", l.id),
            tags,
            words(t, &l.title, vec![l.lesson.clone()]),
            vec![
                ui::button(
                    cx,
                    &format!("dashboard-lesson-edit-{}", l.id),
                    "Edit",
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
                    &format!("Set {}", mode.next().label().to_ascii_lowercase()),
                    Kind::Quiet,
                )
                .on_press(move |app: &mut App, _| cycle_lesson_mode(app, lid_mode.clone()))
                .build(cx)
                .tooltip(format!("Switch to {}", mode.next().label())),
                ui::button(
                    cx,
                    &format!("dashboard-lesson-withdraw-{}", l.id),
                    if l.withdrawn { "Restore" } else { "Withdraw" },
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
        "Engagement lessons",
        Some(ui::info(
            cx,
            "dashboard-lessons-info",
            "Reusable lessons from past engagements. A lesson is off, shadowed (logged only) or injected into agent prompts.",
        )),
        body,
    )
}
