//! Issues: the rail of findings beside the chosen finding's detail, and the header's tools
//! (search, filter, what a row shows, bulk actions, New finding).
//!
//! The rail builds only the rows in sight, and what it lists is held until the issues, the
//! filter, the search or the grouping change (see [`super::rail`]).

use std::rc::Rc;

use domain::FindingLane;
use weft::kit::{ContextMenu, MenuOption};
use weft::{Builtin, ContextEvent, Cx, El, col, row};

use super::model::{SEVERITIES, TRIAGE_STATES, lane_bucket, severity_bucket};
use super::rail::{self, GroupBy};
use super::words::{lane_key, severity_key, triage_key};
use super::{
    IssueRow, Panel, bulk_delete, bulk_lane, bulk_triage, delete_issues, detail, due_words, edit,
    export, issues_placeholder, lane_tone, now_ms, retest_selected, select_issue, set_lane,
    set_panel, set_triage, sla, verdict,
};
use crate::App;
use crate::panes::Pane;
use ui::{self, Kind, space, text as role};

/// What a row of the rail can say under or beside the title: its id and its name.
const FIELDS: [(&str, Option<&str>); 7] = [
    ("severity", Some("findings.field.severity")),
    ("host", Some("ui.host")),
    // `CWE` reads the same in every language.
    ("cwe", None),
    ("lane", Some("findings.field.state")),
    ("status", Some("findings.field.status")),
    ("due", Some("findings.field.due")),
    ("updated", Some("findings.field.updated")),
];
pub(super) const NCOLS: usize = FIELDS.len();
pub(super) const DEFAULT_COLS: [bool; NCOLS] = [true, true, false, true, true, true, false];

const GRID_KEY: &str = "findings-issue-grid";

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    let count = |n: usize| cx.plural("findings.count.issues", n as f64, &[("count", &n)]);
    let mut sev = ui::option_list("findings-filter-sev", cx.text("findings.field.severity"));
    for (i, name) in SEVERITIES.iter().enumerate() {
        let n = f
            .issues
            .iter()
            .filter(|r| severity_bucket(&r.finding.severity) == i)
            .count();
        sev = sev.option(
            format!("findings-filter-sev-{}", name.to_ascii_lowercase()),
            cx.text(severity_key(name)),
            count(n),
            f.severities[i],
        );
    }
    let sev = sev
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.findings.severities.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.findings.severities = [on; 5])
        .build(cx);
    let mut states = ui::option_list("findings-filter-state", cx.text("findings.field.status"));
    for (i, state) in TRIAGE_STATES.iter().enumerate() {
        states = states.option(
            format!("findings-filter-state-{state}"),
            cx.text(triage_key(state)),
            "",
            f.states[i],
        );
    }
    let states = states
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.findings.states.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.findings.states = [on; 5])
        .build(cx);
    let mut lanes = ui::option_list("findings-filter-lane", cx.text("findings.field.state"));
    for (i, lane) in FindingLane::ALL.iter().enumerate() {
        let n = f.issues.iter().filter(|r| lane_bucket(r.lane) == i).count();
        lanes = lanes.option(
            format!("findings-filter-lane-{}", lane.as_str()),
            cx.text(lane_key(*lane)),
            count(n),
            f.lanes[i],
        );
    }
    let lanes = lanes
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.findings.lanes.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.findings.lanes = [on; 3])
        .build(cx);
    let marked = f.issues.iter().filter(|r| r.new_result.is_some()).count();
    let mut new_results =
        ui::option_list("findings-filter-new", cx.text("findings.filter.new_result"));
    for (i, (key, name, n)) in [
        (
            "findings-filter-new-marked",
            "findings.filter.disagrees",
            marked,
        ),
        (
            "findings-filter-new-unmarked",
            "findings.filter.nothing_new",
            f.issues.len() - marked,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        new_results = new_results.option(key, cx.text(name), count(n), f.new_results[i]);
    }
    let new_results = new_results
        .on_toggle(|app: &mut App, _, i, on| {
            if let Some(slot) = app.findings.new_results.get_mut(i) {
                *slot = on;
            }
        })
        .on_all(|app: &mut App, _, on| app.findings.new_results = [on; 2])
        .build(cx);
    ui::popover_panel(
        "findings-filter-panel",
        "findings-filter",
        cx.text("ui.filter"),
    )
    .child(new_results)
    .child(sev)
    .child(lanes)
    .child(states)
    .on_reset(f.active_filters() > 0, |app: &mut App, _| {
        app.findings.severities = [true; 5];
        app.findings.states = [true; 5];
        app.findings.lanes = [true; 3];
        app.findings.new_results = [true; 2];
    })
    .on_close(|app: &mut App, _| app.findings.panel = None)
    .build(cx)
}

fn columns_panel(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    let cols: Vec<ui::Column<'_>> = FIELDS
        .iter()
        .zip(f.columns)
        .map(|(&(id, key), shown)| ui::Column {
            id,
            title: key.map_or("CWE", |key| cx.text(key)),
            shown,
        })
        .collect();
    ui::popover_panel(
        "findings-columns-panel",
        "findings-columns",
        cx.text("findings.issues.row_details"),
    )
    .width(space::XXL * 7.0)
    .child(ui::table_settings(
        cx,
        "findings-col",
        &cols,
        |app: &mut App, _, i| {
            if let Some(slot) = app.findings.columns.get_mut(i) {
                *slot = !*slot;
            }
        },
    ))
    .on_reset(f.columns != DEFAULT_COLS, |app: &mut App, _| {
        app.findings.columns = DEFAULT_COLS;
    })
    .on_close(|app: &mut App, _| app.findings.panel = None)
    .build(cx)
}

/// The header's tools of Issues.
pub(super) fn header_tools(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let f = &app.findings;
    let key = "findings-issues-bar";
    let refresh = |tools: ui::HeaderTools<App>| {
        tools.tool(
            "findings-refresh",
            cx.text("ui.refresh"),
            Builtin::Refresh,
            f.loading,
            |app: &mut App, _| app.refreshing(super::reload),
        )
    };
    if f.issues.is_empty() && f.draft.is_none() {
        // Nothing to search, filter or act on: the page says how to start.
        return refresh(ui::header_tools(key));
    }
    let visible = f.issue_listing().len();
    let count = if visible == f.issues.len() {
        cx.plural(
            "findings.count.issues",
            visible as f64,
            &[("count", &visible)],
        )
    } else {
        cx.format(
            "findings.count.shown_of",
            &[("shown", &visible), ("total", &f.issues.len())],
        )
    };
    let none = f.checked.is_empty();
    let filter = (f.panel == Some(Panel::Filter)).then(|| filter_panel(app, cx));
    let columns = (f.panel == Some(Panel::Columns)).then(|| columns_panel(app, cx));
    let mark = |label: &str, state: &'static str| {
        MenuOption::new(label)
            .disabled(none)
            .on_press(move |app: &mut App, _| bulk_triage(app, state))
    };
    let lane = |label: &str, lane: FindingLane| {
        MenuOption::new(label)
            .disabled(none)
            .on_press(move |app: &mut App, _| bulk_lane(app, lane))
    };
    refresh(
        ui::header_tools(key)
            .search(
                "findings-search",
                cx.text("findings.issues.search"),
                &f.issues_search,
                |app: &mut App, v| app.findings.issues_search = v,
            )
            .count(count)
            .filter(
                "findings-filter",
                f.active_filters(),
                |app: &mut App, on| set_panel(app, Panel::Filter, on),
                filter,
            )
            .table_settings(
                "findings-columns",
                |app: &mut App, on| set_panel(app, Panel::Columns, on),
                columns,
            ),
    )
    .more(mark(cx.text("findings.issues.mark_confirmed"), "confirmed"))
    .more(mark(
        cx.text("findings.issues.mark_false_positive"),
        "false_positive",
    ))
    .more(mark(cx.text("findings.issues.mark_fixed"), "fixed"))
    .more(MenuOption::separator())
    .more(lane(
        cx.text("findings.issues.mark_exploited"),
        FindingLane::Exploited,
    ))
    .more(lane(
        cx.text("findings.issues.mark_refuted"),
        FindingLane::Refuted,
    ))
    .more(lane(
        cx.text("findings.issues.back_to_candidates"),
        FindingLane::Candidate,
    ))
    .more(
        MenuOption::new(cx.text("findings.issues.delete_checked"))
            .icon(Builtin::Trash)
            .danger(true)
            .disabled(none)
            .on_press(|app: &mut App, _| bulk_delete(app)),
    )
    .more(MenuOption::separator())
    .more(sla::menu_entry(cx))
    .more(
        MenuOption::new(cx.text("findings.issues.export_report"))
            .icon(Builtin::Download)
            .on_press(|app: &mut App, _| export::open(app)),
    )
    .primary(
        "findings-new",
        cx.text("findings.action.new"),
        Some(Builtin::Plus),
        f.draft.as_ref().is_some_and(|d| d.id.is_none()),
        |app: &mut App, _| edit::new_finding(app),
    )
}

/// "Mark as" and "State" submenus for the finding `id`.
pub(super) fn move_items(app: &App, id: &str) -> Vec<MenuOption<App>> {
    let marks = TRIAGE_STATES
        .into_iter()
        .map(|state| {
            let id = id.to_string();
            MenuOption::new(app.text(triage_key(state)))
                .on_press(move |app: &mut App, _| set_triage(app, vec![id.clone()], state))
        })
        .collect();
    let current = app
        .findings
        .issue_at
        .get(id)
        .map(|&at| app.findings.issues[at].lane);
    let lanes = FindingLane::ALL
        .iter()
        .map(|&lane| {
            let id = id.to_string();
            MenuOption::new(app.text(lane_key(lane)))
                .disabled(current == Some(lane))
                .on_press(move |app: &mut App, _| set_lane(app, vec![id.clone()], lane))
        })
        .collect();
    vec![
        MenuOption::new(app.text("findings.issues.mark_as")).submenu(marks),
        MenuOption::new(app.text("findings.field.state")).submenu(lanes),
    ]
}

fn issue_menu_items(app: &App) -> Vec<MenuOption<App>> {
    let Some(id) = app.findings.issue_menu_row.clone() else {
        return Vec::new();
    };
    let mut items = vec![
        MenuOption::new(app.text("ui.edit"))
            .icon(Builtin::Pencil)
            .on_press(|app: &mut App, _| edit::edit_selected(app)),
        MenuOption::new(app.text("findings.action.retest"))
            .icon(Builtin::Refresh)
            .disabled(app.findings.retest_busy)
            .on_press(|app: &mut App, _| retest_selected(app)),
    ];
    items.extend(move_items(app, &id));
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new(app.text("ui.delete"))
            .icon(Builtin::Trash)
            .danger(true)
            .on_press(move |app: &mut App, _| delete_issues(app, vec![id.clone()])),
    );
    items
}

/// One row of the rail: the box that ticks it, its title, what [`FIELDS`] shows of it, and the
/// tag of what the rail is not grouped by.
fn issue_row(app: &App, cx: &Cx, issue: &IssueRow) -> El<App> {
    let f = &app.findings;
    let id = issue.finding.id.clone();
    let [severity, host, cwe, lane, status, due, updated] = f.columns;
    let check_id = id.clone();
    let check = ui::checkbox(
        format!("findings-chk-{id}"),
        cx.format("findings.issues.check", &[("title", &issue.finding.title)]),
    )
    .hide_label()
    .state(f.checked.contains(&id))
    .on_change(move |app: &mut App, _, c| {
        if c.is_on() {
            app.findings.checked.insert(check_id.clone());
        } else {
            app.findings.checked.remove(&check_id);
        }
    })
    .build(cx);
    let now = now_ms();
    let words = [
        host.then(|| issue.location_label()),
        cwe.then(|| issue.finding.vuln_class.clone()),
        status.then(|| cx.text(triage_key(&issue.triage_state)).to_string()),
        due.then(|| due_words(cx.strings(), issue, &f.sla, now))
            .flatten(),
        updated.then(|| ui::utc_stamp(issue.updated_ms)),
    ]
    .into_iter()
    .flatten()
    .filter(|w| !w.is_empty())
    .collect::<Vec<_>>()
    .join(", ");
    let tag = match f.group_by {
        GroupBy::Severity => {
            lane.then(|| ui::tag(cx, cx.text(lane_key(issue.lane)), lane_tone(issue.lane)))
        }
        GroupBy::State => severity.then(|| {
            ui::tag(
                cx,
                cx.text(severity_key(&issue.finding.severity)),
                ui::tool::severity_tone(&issue.finding.severity),
            )
        }),
    };
    let pick = id.clone();
    let r = ui::rail_row(format!("findings-row-{id}"), issue.finding.title.clone())
        .detail(words)
        .lead(check)
        .selected(f.selected_id.as_deref() == Some(id.as_str()))
        .on_press(move |app: &mut App, act| {
            act.focus(GRID_KEY);
            select_issue(app, pick.clone());
        });
    verdict::rail_row(cx, r, issue, tag).on_context_menu_with(
        move |app: &mut App, _, ev: ContextEvent| {
            select_issue(app, id.clone());
            app.findings.issue_menu_row = Some(id.clone());
            app.findings.issue_menu.open_at(ev.at);
        },
    )
}

/// The segmented choice of what the rail groups by.
pub(super) fn group_control(app: &App, cx: &Cx) -> El<App> {
    ui::segmented(
        "findings-group",
        cx.text("findings.rail.group_by"),
        GroupBy::ALL.map(|by| cx.text(by.key())),
    )
    .selected(
        GroupBy::ALL
            .iter()
            .position(|&g| g == app.findings.group_by),
    )
    .on_select(|app: &mut App, _, i| {
        if let Some(&by) = GroupBy::ALL.get(i) {
            app.findings.group_by = by;
        }
    })
    .build(cx)
}

/// Space on the chosen row ticks or unticks its box.
fn toggle_check(app: &mut App, id: &str) {
    if !app.findings.checked.remove(id) {
        app.findings.checked.insert(id.to_string());
    }
}

/// The rail of Issues: the head, then the listed findings under their headings.
fn rail_column(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    let listing = f.issue_listing();
    let t = cx.theme();
    let all = listing.all_in(&f.checked);
    let select_all = ui::checkbox("findings-select-all", cx.text("findings.issues.select_all"))
        .hide_label()
        .state(all)
        .on_change({
            let listing = Rc::clone(&listing);
            move |app: &mut App, _, c| {
                for id in listing.ids() {
                    if c.is_on() {
                        app.findings.checked.insert(id.to_string());
                    } else {
                        app.findings.checked.remove(id);
                    }
                }
            }
        })
        .build(cx);
    let tk = ui::Tokens::of(t);
    let top = row()
        .key("findings-rail-head")
        .w_full()
        .shrink(0.0)
        .h(tk.bar_h)
        .pad_xy(space::LG, 0.0)
        .gap(space::SM)
        .align(weft::Align::Center)
        .child(select_all)
        .child(role::label(t, cx.text("findings.rail.group_by")).color(t.colors.text_muted))
        .child(weft::el().grow(1.0))
        .child(group_control(app, cx));
    let body = if listing.is_empty() {
        ui::empty_state(
            cx,
            if f.issues.is_empty() {
                "findings-issues-empty"
            } else {
                "findings-filtered-empty"
            },
            if f.issues.is_empty() {
                cx.text("findings.issues.empty_title")
            } else {
                cx.text("findings.issues.no_match")
            },
            Some(if f.issues.is_empty() {
                cx.text("findings.issues.empty_after_new")
            } else {
                cx.text("findings.issues.no_match_help")
            }),
            None,
        )
    } else {
        let grid = rail::view(
            cx,
            rail::Rail {
                key: GRID_KEY,
                row_key: "findings-row-",
                label: cx.text("findings.rail.findings").to_string(),
                listing: f.issue_rail(),
                row: Rc::new(issue_row),
                chosen: f.selected_id.clone(),
                choose: select_issue,
                space: Some(toggle_check),
            },
        );
        let items = if f.issue_menu.is_open() {
            issue_menu_items(app)
        } else {
            Vec::new()
        };
        ContextMenu::new("findings-issue-menu", grid)
            .items(items)
            .bind(&f.issue_menu, |s: &mut App| &mut s.findings.issue_menu)
            .build(cx)
    };
    col().w_full().h_full().child(top).child(body)
}

pub(super) fn view(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    if let Some(stand_in) = issues_placeholder(app, cx) {
        return stand_in;
    }
    if f.issues.is_empty() && f.draft.is_none() {
        return ui::empty_state(
            cx,
            "findings-issues-empty",
            cx.text("findings.issues.empty_title"),
            Some(cx.text("findings.issues.empty_help")),
            Some(
                ui::button(
                    cx,
                    "findings-empty-new",
                    cx.text("findings.action.new"),
                    Kind::Primary,
                )
                .icon(Builtin::Plus)
                .on_press(|app: &mut App, _| edit::new_finding(app))
                .build(cx),
            ),
        );
    }
    let split = ui::master_detail(
        "findings",
        cx.text("findings.split.list_detail"),
        &f.issues_split,
        app.body_box(cx, Pane::Findings),
    );
    let layout = split.layout();
    let detail = match &f.draft {
        Some(draft) => edit::part(app, cx, layout.second.0, draft),
        None => detail::part(app, cx, layout.second.0),
    };
    split
        .build(cx, rail_column(app, cx), detail, |s| {
            &mut s.findings.issues_split
        })
        .w_full()
        .grow(1.0)
        .h(0.0)
}
