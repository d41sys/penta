//! The exploitation queue: the findings still to prove, a table (severity, finding, OWASP Top 10
//! class, target, state, updated; filtered by state and by class) beside the chosen item's plan over its evidence. The plan part holds a run
//! bar with what can be done to the item: Retest, the moves its lane offers (a candidate is
//! marked exploited or not exploitable; either goes back to the candidates by Reopen), Send to
//! Repeater and Open finding. A move changes the row at once and is stored.

use std::rc::Rc;

use weft::{Align, Builtin, Cursor, Cx, El, col, el, wrap_row};

use super::Listing;
use super::detail::{can_retest, owasp_words, poc_section, section};
use super::model::{
    QueueMove, SEVERITIES, class_cell, class_choices, queue_moves, severity_bucket, triage_label,
};
use super::{
    IssueRow, Master, OpenMenu, evidence, issues_placeholder, lane_label, lane_tone,
    move_queue_item, retest, select_queue_item, set_queue_class, set_queue_lane, show_issue,
};
use crate::App;
use crate::panes::Pane;
use crate::panes::message::{self, Message, Part};
use ui::listing as table;
use ui::{self, FadeScroll, Held, Item, Kind, Size, Tokens, grid, space, text as role, text_w};

/// The table's columns: the finding takes the room; the target, the time and last the class
/// leave a narrow table, in that order.
const COLS: [grid::Col<'static>; 6] = [
    grid::Col::text("Severity", 84.0),
    grid::Col::fill("Finding", 120.0),
    grid::Col::text("Class", 152.0).drops(1),
    grid::Col::text("Target", 200.0).drops(3),
    grid::Col::text("State", 124.0),
    grid::Col::num("Updated", 136.0).drops(2),
];

/// What the queue's state filter offers, in [`super::QUEUE_LANES`] order.
const LANE_CHOICES: [&str; 4] = ["All states", "Candidate", "Exploited", "Not exploitable"];

const GRID_KEY: &str = "findings-queue-grid";

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let f = &app.findings;
    if let Some(stand_in) = issues_placeholder(app, cx) {
        return stand_in;
    }
    if f.queue_total == 0 {
        return ui::empty_state(
            cx,
            "findings-queue-empty",
            "No candidates to exploit",
            Some(
                "Open candidate findings show here by OWASP Top 10 class. Passive checks, imports and new findings start as candidates.",
            ),
            Some(
                ui::button(cx, "findings-queue-open-issues", "Open issues", Kind::Quiet)
                    .on_press(|app: &mut App, _| {
                        super::select_section(app, 0);
                    })
                    .build(cx),
            ),
        );
    }
    let listing = f.queue_listing();
    let chosen = f.queue_chosen();
    let content = Master {
        key: "findings-queue",
        share: 0.6,
        list_px: Some(520.0),
        size,
        width,
        list: (&f.queue_split, |s| &mut s.findings.queue_split),
        detail: (&f.queue_detail_split, |s| {
            &mut s.findings.queue_detail_split
        }),
    }
    .build(
        app,
        cx,
        |w| table(app, cx, Rc::clone(&listing), chosen, w),
        |_| plan(app, cx, chosen),
        |w| chosen.and_then(|issue| evidence::part(app, cx, w, issue, false)),
    )
    .w_full()
    .grow(1.0)
    .h(0.0);
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar(app, cx, width, listing.len()))
        .child(content)
}

fn toolbar(app: &App, cx: &Cx, width: f32, shown: usize) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let lanes = ui::select("findings-queue-lane", "Show state")
        .options(LANE_CHOICES)
        .selected(Some(f.queue_lane))
        .open(f.open_menu == Some(OpenMenu::QueueLane))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::QueueLane);
        })
        .on_choose(|app: &mut App, i| {
            app.findings.open_menu = None;
            set_queue_lane(app, i);
        })
        .build(cx);
    let lanes_w = ui::control_w(t, "Not exploitable", true) + space::SM;
    let choices = class_choices();
    let classes_w = choices
        .iter()
        .map(|c| ui::control_w(t, c, true))
        .fold(0.0, f32::max)
        + space::SM;
    let classes = ui::select("findings-queue-class", "Show class")
        .options(choices)
        .selected(Some(f.queue_class))
        .open(f.open_menu == Some(OpenMenu::QueueClass))
        .on_open(|app: &mut App, open| {
            app.findings.open_menu = open.then_some(OpenMenu::QueueClass);
        })
        .on_choose(|app: &mut App, i| {
            app.findings.open_menu = None;
            set_queue_class(app, i);
        })
        .build(cx);
    let total = f.queue_total;
    let count_words = if shown == total {
        ui::count_label(shown, "item", "items")
    } else {
        format!("{shown} of {total}")
    };
    let count_w = text_w(tk.text.label.size, &count_words) + space::XS;
    let count = role::label(t, count_words)
        .key("findings-queue-count")
        .tabular_nums();
    ui::toolbar("findings-queue-bar", width)
        .start(Item::new(lanes, lanes_w))
        .start(Item::new(classes, classes_w))
        .end(Item::new(count, count_w))
        .build(app, cx)
}

/// The queue grid of `listing`, `width` wide, `chosen` the row the plan is about.
fn table(
    app: &App,
    cx: &Cx,
    listing: Rc<Held<Listing>>,
    chosen: Option<&IssueRow>,
    width: f32,
) -> El<App> {
    let t = cx.theme();
    let head: table::HeadFn<App> = Rc::new(move |_, cx| {
        let ink = grid::Ink::of(cx.theme());
        grid::Table::new(&ink, &COLS)
            .fit(width)
            .head()
            .fill(ui::color::island(cx.theme()))
    });
    let body = if listing.is_empty() {
        let show_all = ui::button(cx, "findings-queue-show-all", "Show all", Kind::Quiet)
            .on_press(|app: &mut App, _| {
                set_queue_lane(app, 0);
                set_queue_class(app, 0);
            })
            .build(cx);
        col()
            .w_full()
            .h_full()
            .child(head(app, cx))
            .child(ui::empty_state(
                cx,
                "findings-queue-filtered-empty",
                "Nothing matches",
                Some("Choose another state or class to see the rest of the queue."),
                Some(show_all),
            ))
    } else {
        let chosen_id = chosen.map(|c| c.finding.id.clone());
        let row: table::RowFn<App> = {
            let (listing, chosen_id) = (Rc::clone(&listing), chosen_id.clone());
            Rc::new(move |app: &App, cx: &Cx, r: usize| {
                let t = cx.theme();
                let ink = grid::Ink::of(t);
                let Some(issue) = listing
                    .rows
                    .get(r)
                    .and_then(|&at| app.findings.issues.get(at))
                else {
                    return el();
                };
                let id = issue.finding.id.clone();
                let target = issue.location_label();
                let class = class_cell(&issue.finding.vuln_class);
                let (pick, open) = (id.clone(), id.clone());
                grid::Table::new(&ink, &COLS)
                    .fit(width)
                    .row(
                        chosen_id.as_deref() == Some(id.as_str()),
                        [
                            Some(ui::tag(
                                cx,
                                SEVERITIES[severity_bucket(&issue.finding.severity)],
                                ui::tool::severity_tone(&issue.finding.severity),
                            )),
                            Some(grid::words(&ink, issue.finding.title.clone(), ink.body)),
                            Some(grid::words(&ink, class, ink.body)),
                            Some(grid::data(&ink, target.clone(), ink.body).tooltip(target)),
                            Some(
                                grid::words(
                                    &ink,
                                    lane_label(issue.lane),
                                    ui::tool::tone_ink(t, lane_tone(issue.lane)),
                                )
                                .key(format!("findings-queue-state-{id}")),
                            ),
                            Some(grid::figure(&ink, ui::utc_stamp(issue.updated_ms))),
                        ],
                    )
                    .cursor(Cursor::Pointer)
                    .on_press_with(move |app: &mut App, act| {
                        act.focus(GRID_KEY);
                        select_queue_item(app, pick.clone());
                    })
                    // A double press opens the finding, as the Open finding button does.
                    .on_double_click_with(move |app: &mut App, _| show_issue(app, open.clone()))
            })
        };
        table::grid(
            cx,
            table::Grid {
                key: GRID_KEY,
                row_key: "findings-queue-row-",
                label: "Exploitation queue",
                listing: Rc::clone(&listing),
                columns: COLS.len(),
                head,
                row,
                chosen: chosen_id,
                choose: select_queue_item,
                space: None,
            },
        )
    };
    ui::part("findings-queue-list").body([body]).build(t)
}

/// The chosen item's plan: its strip (the finding, its state), the run bar, then the target,
/// the proof of concept and the retests, and how to verify the class.
fn plan(app: &App, cx: &Cx, chosen: Option<&IssueRow>) -> El<App> {
    let t = cx.theme();
    let Some(issue) = chosen else {
        return ui::part("findings-plan")
            .title("Plan")
            .body([ui::empty_state(
                cx,
                "findings-plan-empty",
                "No item to plan",
                Some("Choose a state that has items to see the plan for one."),
                None,
            )])
            .build(t);
    };
    let strip = ui::part::title_strip(
        t,
        "findings-plan-strip",
        Some(&issue.finding.title),
        None,
        Some((lane_label(issue.lane).to_string(), lane_tone(issue.lane))),
        [],
    );
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-plan-scroll", ui::Surface::Island)
        .child(target(cx, issue))
        .child(poc_section(
            cx,
            "findings-plan-poc",
            "Proof of concept",
            issue,
        ))
        .child(verify(cx, issue))
        .children(evidence::empty(cx, issue, false));
    ui::part("findings-plan")
        .bar(strip)
        .body([run_bar(app, cx, issue), ui::divider(t), scroll])
        .build(t)
}

/// What to attack: where, the class it falls in, how bad and what is known of it.
fn target(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sev = SEVERITIES[severity_bucket(&issue.finding.severity)];
    col()
        .key("findings-plan-target")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(ui::form::fact(t, "Target", issue.location_label()))
        .child(ui::form::fact(
            t,
            "Class",
            format!("{}, {}", owasp_words(issue), issue.finding.vuln_class),
        ))
        .child(ui::form::fact(
            t,
            "Severity",
            issue
                .cvss_score
                .map_or_else(|| sev.to_string(), |s| format!("{sev}, CVSS {s:.1}")),
        ))
        .child(ui::form::fact(
            t,
            "Status",
            triage_label(&issue.triage_state).to_string(),
        ))
}

/// How to tell the finding is real, from the class's remediation entry.
fn verify(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let rem = domain::lookup_living_remediation(&issue.finding.vuln_class);
    let words = if rem.verification_step.trim().is_empty() {
        role::body(t, "No verification step is on record for this class.")
            .color(t.colors.text_muted)
    } else {
        role::body(t, rem.verification_step.clone())
    };
    section(
        cx,
        "findings-plan-verify",
        "How to verify",
        Vec::new(),
        vec![words],
    )
}

/// The run bar: Retest, the moves the lane offers, Send to Repeater, Open finding.
fn run_bar(app: &App, cx: &Cx, issue: &IssueRow) -> El<App> {
    let f = &app.findings;
    let tk = Tokens::of(cx.theme());
    let id = issue.finding.id.clone();
    let mut bar = wrap_row()
        .key("findings-plan-run")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .align(Align::Center);
    let rt = id.clone();
    bar = bar.child(
        ui::button(
            cx,
            "findings-queue-retest",
            if f.retest_busy {
                "Retesting…"
            } else {
                "Retest"
            },
            Kind::Quiet,
        )
        .icon(Builtin::Refresh)
        .disabled(f.retest_busy || !can_retest(issue))
        .on_press(move |app: &mut App, _| retest(app, rt.clone()))
        .build(cx),
    );
    for &mv in queue_moves(issue.lane) {
        let target = id.clone();
        bar = bar.child(
            ui::button(
                cx,
                &format!("findings-queue-move-{}", mv.slug()),
                mv.label(),
                if mv == QueueMove::MarkExploited {
                    Kind::Primary
                } else {
                    Kind::Quiet
                },
            )
            .on_press(move |app: &mut App, _| move_queue_item(app, &target, mv))
            .build(cx),
        );
    }
    let exchange =
        evidence::exchange_at(issue, f.evidence_pick).map(|id| match f.exchanges.get(&id) {
            Some(r) => Message::from_record(r, "Findings"),
            None => Message {
                url: format!("Exchange #{id}"),
                record: Some(id),
                source: "Findings".to_string(),
                ..Message::default()
            },
        });
    bar = bar.child(
        ui::button(
            cx,
            "findings-queue-repeater",
            "Send to Repeater",
            Kind::Ghost,
        )
        .icon(Builtin::Send)
        .disabled(exchange.is_none())
        .on_press(move |app: &mut App, act| {
            if let Some(msg) = &exchange {
                message::send_read(app, act, Pane::Repeater, msg, Part::Request);
            }
        })
        .build(cx),
    );
    let open = id;
    bar.child(
        ui::button(cx, "findings-queue-open", "Open finding", Kind::Ghost)
            .on_press(move |app: &mut App, _| show_issue(app, open.clone()))
            .build(cx),
    )
}
