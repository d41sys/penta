//! The exploitation queue: the findings still to prove, a rail (grouped like Issues', filtered
//! by state and by class in the header) beside the chosen item's plan: the target, the proof of
//! concept, the retests, how to verify and the evidence, over the bar of what can be done:
//! Retest, the moves its state offers (a candidate is marked exploited or not exploitable;
//! either goes back to the candidates by Reopen), Send to Repeater and Open finding. A move
//! changes the row at once and is stored.

use std::rc::Rc;

use weft::kit::MenuOption;
use weft::{Align, Builtin, Cx, El, col};

use super::detail::{can_retest, fact, owasp_words, poc_section, retests_section, section};
use super::issues::group_control;
use super::model::{OTHER_CLASS, QueueMove, class_cell, class_choices, class_slot, queue_moves};
use super::rail::{self, GroupBy};
use super::words::{lane_key, severity_key, triage_key};
use super::{
    IssueRow, OpenMenu, Panel, evidence, issues_placeholder, lane_tone, move_queue_item, retest,
    select_queue_item, set_panel, set_queue_class, set_queue_lane, show_issue, sla, verdict,
};
use crate::App;
use crate::panes::Pane;
use crate::panes::message::{self, Message, Part};
use ui::{self, FadeScroll, Kind, Tokens, space, text as role};

/// What the queue's state filter offers, in [`super::QUEUE_LANES`] order.
const LANE_CHOICES: [&str; 4] = [
    "findings.queue.all_states",
    "findings.lane.candidate",
    "findings.lane.exploited",
    "findings.lane.refuted",
];

const GRID_KEY: &str = "findings-queue-grid";

/// How tall the request and response stand in the plan's reading column.
const EVIDENCE_H: f32 = 360.0;

/// The header's tools of the queue.
pub(super) fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let f = &app.findings;
    let tools = ui::header_tools("findings-issues-bar").tool(
        "findings-refresh",
        cx.text("ui.refresh"),
        Builtin::Refresh,
        f.loading,
        |app: &mut App, _| app.refreshing(super::reload),
    );
    if f.queue_total == 0 {
        return tools;
    }
    let shown = f.queue_listing().len();
    let count = if shown == f.queue_total {
        cx.plural("findings.count.items", shown as f64, &[("count", &shown)])
    } else {
        cx.format(
            "findings.count.shown_of",
            &[("shown", &shown), ("total", &f.queue_total)],
        )
    };
    let active = usize::from(f.queue_lane != 0) + usize::from(f.queue_class != 0);
    let panel = (f.panel == Some(Panel::Filter)).then(|| filter_panel(app, cx));
    tools
        .count(count)
        .filter(
            "findings-queue-filter",
            active,
            |app: &mut App, on| set_panel(app, Panel::Filter, on),
            panel,
        )
        .more(sla::menu_entry(cx))
}

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    let lanes = ui::select("findings-queue-lane", cx.text("findings.queue.show_state"))
        .options(LANE_CHOICES.map(|key| cx.text(key)))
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
    // The first and last choices are words; the classes between are OWASP's names.
    let mut choices = class_choices();
    if let Some(first) = choices.first_mut() {
        *first = cx.text("findings.queue.all_classes").to_string();
    }
    if let Some(last) = choices.last_mut() {
        *last = cx.text("findings.queue.not_top_10").to_string();
    }
    let classes = ui::select("findings-queue-class", cx.text("findings.queue.show_class"))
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
    ui::popover_panel(
        "findings-queue-filter-panel",
        "findings-queue-filter",
        cx.text("ui.filter"),
    )
    .child(ui::form::field(
        cx,
        "findings-queue-lane-field",
        cx.text("findings.field.state"),
        lanes,
    ))
    .child(ui::form::field(
        cx,
        "findings-queue-class-field",
        cx.text("findings.field.class"),
        classes,
    ))
    .on_reset(
        f.queue_lane != 0 || f.queue_class != 0,
        |app: &mut App, _| {
            set_queue_lane(app, 0);
            set_queue_class(app, 0);
        },
    )
    .on_close(|app: &mut App, _| app.findings.panel = None)
    .build(cx)
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    if let Some(stand_in) = issues_placeholder(app, cx) {
        return stand_in;
    }
    if f.queue_total == 0 {
        return ui::empty_state(
            cx,
            "findings-queue-empty",
            cx.text("findings.queue.empty_title"),
            Some(cx.text("findings.queue.empty_help")),
            Some(
                ui::button(
                    cx,
                    "findings-queue-open-issues",
                    cx.text("findings.queue.open_issues"),
                    Kind::Primary,
                )
                .on_press(|app: &mut App, _| {
                    super::select_section(app, 0);
                })
                .build(cx),
            ),
        );
    }
    let split = ui::master_detail(
        "findings-queue",
        cx.text("findings.split.list_detail"),
        &f.queue_split,
        app.body_box(cx, Pane::Findings),
    );
    let layout = split.layout();
    let chosen = f.queue_chosen();
    split
        .build(
            cx,
            rail_column(app, cx, chosen),
            plan(app, cx, layout.second.0, chosen),
            |s| &mut s.findings.queue_split,
        )
        .w_full()
        .grow(1.0)
        .h(0.0)
}

/// The rail: what to group by over the queued findings.
fn rail_column(app: &App, cx: &Cx, chosen: Option<&IssueRow>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let top = weft::row()
        .key("findings-queue-rail-head")
        .w_full()
        .shrink(0.0)
        .h(tk.bar_h)
        .pad_xy(space::LG, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .child(role::label(t, cx.text("findings.rail.group_by")).color(t.colors.text_muted))
        .child(weft::el().grow(1.0))
        .child(group_control(app, cx));
    let listing = f.queue_rail();
    let body = if listing.is_empty() {
        let show_all = ui::button(
            cx,
            "findings-queue-show-all",
            cx.text("findings.queue.show_all"),
            Kind::Quiet,
        )
        .on_press(|app: &mut App, _| {
            set_queue_lane(app, 0);
            set_queue_class(app, 0);
        })
        .build(cx);
        ui::empty_state(
            cx,
            "findings-queue-filtered-empty",
            cx.text("findings.queue.no_match"),
            Some(cx.text("findings.queue.no_match_help")),
            Some(show_all),
        )
    } else {
        rail::view(
            cx,
            rail::Rail {
                key: GRID_KEY,
                row_key: "findings-queue-row-",
                label: cx.text("findings.tab.queue").to_string(),
                listing,
                row: Rc::new(queue_row),
                chosen: chosen.map(|c| c.finding.id.clone()),
                choose: select_queue_item,
                space: None,
            },
        )
    };
    col().w_full().h_full().child(top).child(body)
}

fn queue_row(app: &App, cx: &Cx, issue: &IssueRow) -> El<App> {
    let f = &app.findings;
    let id = issue.finding.id.clone();
    let chosen = f.queue_chosen().map(|c| c.finding.id.as_str()) == Some(id.as_str());
    let class = if class_slot(&issue.finding.vuln_class) == OTHER_CLASS {
        cx.text("findings.class.other").to_string()
    } else {
        class_cell(&issue.finding.vuln_class)
    };
    let words = format!("{class}, {}", issue.location_label());
    let tag = match f.group_by {
        GroupBy::Severity => ui::tag(cx, cx.text(lane_key(issue.lane)), lane_tone(issue.lane))
            .key(format!("findings-queue-state-{id}"))
            .label(cx.text(lane_key(issue.lane))),
        GroupBy::State => ui::tag(
            cx,
            cx.text(severity_key(&issue.finding.severity)),
            ui::tool::severity_tone(&issue.finding.severity),
        ),
    };
    let (pick, open) = (id.clone(), id.clone());
    let r = ui::rail_row(
        format!("findings-queue-row-{id}"),
        issue.finding.title.clone(),
    )
    .detail(words)
    .selected(chosen)
    .on_press(move |app: &mut App, act| {
        act.focus(GRID_KEY);
        select_queue_item(app, pick.clone());
    });
    verdict::rail_row(cx, r, issue, Some(tag))
        // A double press opens the finding, as the Open finding button does.
        .on_double_click_with(move |app: &mut App, _| show_issue(app, open.clone()))
}

/// The chosen item's plan, `width` wide, over its actions.
fn plan(app: &App, cx: &Cx, width: f32, chosen: Option<&IssueRow>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(issue) = chosen else {
        return ui::empty_state(
            cx,
            "findings-plan-empty",
            cx.text("findings.queue.no_item"),
            Some(cx.text("findings.queue.no_item_help")),
            None,
        );
    };
    let head = col()
        .key("findings-plan-head")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(role::title(t, issue.finding.title.clone()).max_lines(3))
        .child(
            weft::row()
                .gap(space::SM)
                .align(Align::Center)
                .child(ui::tag(
                    cx,
                    cx.text(lane_key(issue.lane)),
                    lane_tone(issue.lane),
                )),
        );
    let bound = evidence::part(app, cx, width, issue, false).map(|part| {
        col()
            .w_full()
            .h(EVIDENCE_H)
            .shrink(0.0)
            .child(part.w_full().grow(1.0).h(0.0))
    });
    let scroll = col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "findings-plan-scroll", ui::Surface::Island)
        .child(head)
        .children(verdict::new_result(
            app,
            cx,
            "findings-plan-new-result",
            issue,
        ))
        .child(target(cx, issue))
        .child(poc_section(
            cx,
            "findings-plan-poc",
            cx.text("findings.queue.poc"),
            issue,
        ))
        .child(retests_section(cx, "findings-plan-retests", issue))
        .child(verdict::history(cx, "findings-plan-verdicts", issue))
        .child(verify(cx, issue))
        .children(bound)
        .children(evidence::empty(cx, issue, false));
    col()
        .key("findings-plan")
        .w_full()
        .h_full()
        .child(scroll)
        .child(run_bar(app, cx, width, issue))
}

/// What to attack: where, the class it falls in, how bad and what is known of it.
fn target(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let sev = cx.text(severity_key(&issue.finding.severity));
    col()
        .key("findings-plan-target")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, tk.block)
        .gap(space::SM)
        .child(ui::form::fact(
            t,
            cx.text("findings.queue.target"),
            issue.location_label(),
        ))
        .child(ui::form::fact(
            t,
            cx.text("findings.field.class"),
            format!("{}, {}", owasp_words(cx, issue), issue.finding.vuln_class),
        ))
        .child(fact(
            t,
            cx.text("findings.field.severity"),
            issue
                .cvss_score
                .map_or_else(|| sev.to_string(), |s| format!("{sev}, CVSS {s:.1}")),
            false,
        ))
        .child(fact(
            t,
            cx.text("findings.field.status"),
            cx.text(triage_key(&issue.triage_state)).to_string(),
            false,
        ))
}

/// How to tell the finding is real, from the class's remediation entry.
fn verify(cx: &Cx, issue: &IssueRow) -> El<App> {
    let t = cx.theme();
    let rem = domain::lookup_living_remediation(&issue.finding.vuln_class).plain();
    let words = if rem.verification_step.trim().is_empty() {
        role::body(t, cx.text("findings.queue.no_verify_step")).color(t.colors.text_muted)
    } else {
        role::body(t, rem.verification_step.clone())
    };
    section(
        cx,
        "findings-plan-verify",
        cx.text("findings.queue.how_to_verify"),
        Vec::new(),
        vec![words],
    )
}

/// The least detail width that holds every button side by side.
const RUN_BAR_W: f32 = 620.0;

/// Send to Repeater and Open finding on the leading side; Retest and the moves the state
/// offers on the trailing one, the primary last.
fn run_bar(app: &App, cx: &Cx, width: f32, issue: &IssueRow) -> El<App> {
    let f = &app.findings;
    let id = issue.finding.id.clone();
    let (rt, again) = (id.clone(), id.clone());
    // In a narrow page Retest folds into More with the two ways out of the queue.
    let narrow = width < RUN_BAR_W;
    let can = !f.retest_busy && can_retest(issue);
    let mut end = Vec::new();
    if !narrow {
        end.push(
            ui::button(
                cx,
                "findings-queue-retest",
                if f.retest_busy {
                    cx.text("findings.action.retesting")
                } else {
                    cx.text("findings.action.retest")
                },
                Kind::Quiet,
            )
            .icon(Builtin::Refresh)
            .disabled(!can)
            .on_press(move |app: &mut App, _| retest(app, rt.clone()))
            .build(cx),
        );
    }
    let mut moves: Vec<QueueMove> = queue_moves(issue.lane).to_vec();
    moves.sort_by_key(|&mv| mv == QueueMove::MarkExploited);
    for mv in moves {
        let target = id.clone();
        end.push(
            ui::button(
                cx,
                &format!("findings-queue-move-{}", mv.slug()),
                cx.text(mv.key()),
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
    let open = id;
    let has_exchange = exchange.is_some();
    let send = move |app: &mut App, act: &mut weft::Act| {
        if let Some(msg) = &exchange {
            message::send_read(app, act, Pane::Repeater, msg, Part::Request);
        }
    };
    let start = if narrow {
        let is_open = f.open_menu == Some(OpenMenu::Mark);
        let trigger =
            ui::icon_button(cx, "findings-queue-more", cx.text("ui.more"), Builtin::Dots).build(cx);
        let items = if is_open {
            vec![
                MenuOption::new(cx.text("findings.action.retest"))
                    .icon(Builtin::Refresh)
                    .disabled(!can)
                    .on_press(move |app: &mut App, _| retest(app, again.clone())),
                MenuOption::new(cx.text("findings.queue.send_to_repeater"))
                    .icon(Builtin::Send)
                    .disabled(!has_exchange)
                    .on_press(send),
                MenuOption::new(cx.text("findings.queue.open_finding"))
                    .on_press(move |app: &mut App, _| show_issue(app, open.clone())),
            ]
        } else {
            Vec::new()
        };
        vec![
            ui::dropdown(
                cx,
                "findings-queue-more",
                cx.text("ui.more"),
                trigger,
                is_open,
            )
            .items(items)
            .on_open(|app: &mut App, o| {
                app.findings.open_menu = o.then_some(OpenMenu::Mark);
            })
            .build(cx),
        ]
    } else {
        vec![
            ui::button(
                cx,
                "findings-queue-repeater",
                cx.text("findings.queue.send_to_repeater"),
                Kind::Ghost,
            )
            .icon(Builtin::Send)
            .disabled(!has_exchange)
            .on_press(send)
            .build(cx),
            ui::button(
                cx,
                "findings-queue-open",
                cx.text("findings.queue.open_finding"),
                Kind::Ghost,
            )
            .on_press(move |app: &mut App, _| show_issue(app, open.clone()))
            .build(cx),
        ]
    };
    ui::action_bar(cx, "findings-plan-run", start, end)
}
