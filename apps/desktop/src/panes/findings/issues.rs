//! Issues: the rail of findings beside the chosen finding's detail, and the header's tools
//! (search, filter, what a row shows, bulk actions, New finding).
//!
//! The rail builds only the rows in sight, and what it lists is held until the issues, the
//! filter, the search or the grouping change (see [`super::rail`]).

use std::rc::Rc;

use domain::FindingLane;
use weft::kit::{ContextMenu, MenuOption};
use weft::{Builtin, ContextEvent, Cx, El, col, row};

use super::model::{
    SEVERITIES, TRIAGE_STATES, lane_bucket, lane_label, severity_bucket, triage_label,
};
use super::rail::{self, GroupBy};
use super::{
    IssueRow, Panel, bulk_delete, bulk_lane, bulk_triage, delete_issues, detail, due_words, edit,
    export, issues_placeholder, lane_tone, now_ms, retest_selected, select_issue, set_lane,
    set_panel, set_triage, sla,
};
use crate::App;
use crate::panes::Pane;
use ui::{self, Kind, space, text as role};

/// What a row of the rail can say under or beside the title: its id and its name.
const FIELDS: [(&str, &str); 7] = [
    ("severity", "Severity"),
    ("host", "Host"),
    ("cwe", "CWE"),
    ("lane", "State"),
    ("status", "Status"),
    ("due", "Due"),
    ("updated", "Updated"),
];
pub(super) const NCOLS: usize = FIELDS.len();
pub(super) const DEFAULT_COLS: [bool; NCOLS] = [true, true, false, true, true, true, false];

const GRID_KEY: &str = "findings-issue-grid";

fn filter_panel(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    let mut sev = ui::option_list("findings-filter-sev", "Severity");
    for (i, name) in SEVERITIES.iter().enumerate() {
        let n = f
            .issues
            .iter()
            .filter(|r| severity_bucket(&r.finding.severity) == i)
            .count();
        sev = sev.option(
            format!("findings-filter-sev-{}", name.to_ascii_lowercase()),
            *name,
            ui::count_label(n, "issue", "issues"),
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
    let mut states = ui::option_list("findings-filter-state", "Status");
    for (i, state) in TRIAGE_STATES.iter().enumerate() {
        states = states.option(
            format!("findings-filter-state-{state}"),
            triage_label(state),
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
    let mut lanes = ui::option_list("findings-filter-lane", "State");
    for (i, lane) in FindingLane::ALL.iter().enumerate() {
        let n = f.issues.iter().filter(|r| lane_bucket(r.lane) == i).count();
        lanes = lanes.option(
            format!("findings-filter-lane-{}", lane.as_str()),
            lane_label(*lane),
            ui::count_label(n, "issue", "issues"),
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
    ui::popover_panel("findings-filter-panel", "findings-filter", "Filter")
        .child(sev)
        .child(lanes)
        .child(states)
        .on_reset(f.active_filters() > 0, |app: &mut App, _| {
            app.findings.severities = [true; 5];
            app.findings.states = [true; 5];
            app.findings.lanes = [true; 3];
        })
        .on_close(|app: &mut App, _| app.findings.panel = None)
        .build(cx)
}

fn columns_panel(app: &App, cx: &Cx) -> El<App> {
    let f = &app.findings;
    let cols: Vec<ui::Column<'_>> = FIELDS
        .iter()
        .zip(f.columns)
        .map(|(&(id, title), shown)| ui::Column { id, title, shown })
        .collect();
    ui::popover_panel("findings-columns-panel", "findings-columns", "Row details")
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
            "Refresh",
            Builtin::Refresh,
            f.loading,
            |app: &mut App, _| super::reload(app),
        )
    };
    if f.issues.is_empty() && f.draft.is_none() {
        // Nothing to search, filter or act on: the page says how to start.
        return refresh(ui::header_tools(key));
    }
    let visible = f.issue_listing().len();
    let count = if visible == f.issues.len() {
        ui::count_label(visible, "issue", "issues")
    } else {
        format!("{visible} of {}", f.issues.len())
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
                "Search issues",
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
    .more(mark("Mark checked as confirmed", "confirmed"))
    .more(mark("Mark checked as false positive", "false_positive"))
    .more(mark("Mark checked as fixed", "fixed"))
    .more(MenuOption::separator())
    .more(lane("Mark checked as exploited", FindingLane::Exploited))
    .more(lane(
        "Mark checked as not exploitable",
        FindingLane::Refuted,
    ))
    .more(lane(
        "Move checked back to candidates",
        FindingLane::Candidate,
    ))
    .more(
        MenuOption::new("Delete checked")
            .icon(Builtin::Trash)
            .danger(true)
            .disabled(none)
            .on_press(|app: &mut App, _| bulk_delete(app)),
    )
    .more(MenuOption::separator())
    .more(sla::menu_entry())
    .more(
        MenuOption::new("Export report…")
            .icon(Builtin::Download)
            .on_press(|app: &mut App, _| export::open(app)),
    )
    .primary(
        "findings-new",
        "New finding",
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
            MenuOption::new(triage_label(state))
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
            MenuOption::new(lane_label(lane))
                .disabled(current == Some(lane))
                .on_press(move |app: &mut App, _| set_lane(app, vec![id.clone()], lane))
        })
        .collect();
    vec![
        MenuOption::new("Mark as").submenu(marks),
        MenuOption::new("State").submenu(lanes),
    ]
}

fn issue_menu_items(app: &App) -> Vec<MenuOption<App>> {
    let Some(id) = app.findings.issue_menu_row.clone() else {
        return Vec::new();
    };
    let mut items = vec![
        MenuOption::new("Edit")
            .icon(Builtin::Pencil)
            .on_press(|app: &mut App, _| edit::edit_selected(app)),
        MenuOption::new("Retest")
            .icon(Builtin::Refresh)
            .disabled(app.findings.retest_busy)
            .on_press(|app: &mut App, _| retest_selected(app)),
    ];
    items.extend(move_items(app, &id));
    items.push(MenuOption::separator());
    items.push(
        MenuOption::new("Delete")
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
        format!("Check {}", issue.finding.title),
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
        status.then(|| triage_label(&issue.triage_state).to_string()),
        due.then(|| due_words(issue, &f.sla, now)).flatten(),
        updated.then(|| ui::utc_stamp(issue.updated_ms)),
    ]
    .into_iter()
    .flatten()
    .filter(|w| !w.is_empty())
    .collect::<Vec<_>>()
    .join(", ");
    let tag = match f.group_by {
        GroupBy::Severity => {
            lane.then(|| ui::tag(cx, lane_label(issue.lane), lane_tone(issue.lane)))
        }
        GroupBy::State => severity.then(|| {
            ui::tag(
                cx,
                SEVERITIES[severity_bucket(&issue.finding.severity)],
                ui::tool::severity_tone(&issue.finding.severity),
            )
        }),
    };
    let pick = id.clone();
    let mut r = ui::rail_row(format!("findings-row-{id}"), issue.finding.title.clone())
        .detail(words)
        .lead(check)
        .selected(f.selected_id.as_deref() == Some(id.as_str()))
        .on_press(move |app: &mut App, act| {
            act.focus(GRID_KEY);
            select_issue(app, pick.clone());
        });
    if let Some(tag) = tag {
        r = r.trail(tag);
    }
    r.build(cx)
        .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
            select_issue(app, id.clone());
            app.findings.issue_menu_row = Some(id.clone());
            app.findings.issue_menu.open_at(ev.at);
        })
}

/// The segmented choice of what the rail groups by.
pub(super) fn group_control(app: &App, cx: &Cx) -> El<App> {
    ui::segmented(
        "findings-group",
        "Group by",
        GroupBy::ALL.map(GroupBy::label),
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
    let select_all = ui::checkbox("findings-select-all", "Select all shown")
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
        .child(role::label(t, "Group by").color(t.colors.text_muted))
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
                "No findings yet"
            } else {
                "No issues match"
            },
            Some(if f.issues.is_empty() {
                "Your new finding shows here after you save it."
            } else {
                "Clear the search or turn severities and states back on in Filter."
            }),
            None,
        )
    } else {
        let grid = rail::view(
            cx,
            rail::Rail {
                key: GRID_KEY,
                row_key: "findings-row-",
                label: "Findings",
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
            "No findings yet",
            Some(
                "Findings come from scanner verification, agent PoC replay, scan ingestion and promoted passive alerts, or write one yourself.",
            ),
            Some(
                ui::button(cx, "findings-empty-new", "New finding", Kind::Primary)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| edit::new_finding(app))
                    .build(cx),
            ),
        );
    }
    let split = ui::master_detail(
        "findings",
        "Resize the list and the detail",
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
