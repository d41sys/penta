//! Issues: the toolbar (search, count, filter, table settings, bulk actions), the table of
//! findings in a part beside the chosen finding's detail over its evidence.
//!
//! The table is a virtual grid on the shared [`grid::Table`]: only the rows in sight are
//! built, and the rows it lists are held until the issues, the filter or the search change
//! (see [`super::table`]).

use std::rc::Rc;

use domain::FindingLane;
use weft::kit::{ContextMenu, MenuOption};
use weft::{Builtin, ContextEvent, Cursor, Cx, El, TextAlign, el};

use super::Listing;
use super::model::{
    SEVERITIES, TRIAGE_STATES, lane_bucket, lane_label, severity_bucket, triage_label,
};
use super::{
    IssueRow, Master, Panel, bulk_delete, bulk_lane, bulk_triage, delete_issues, detail, due_of,
    due_words, edit, evidence, export, issues_placeholder, lane_tone, now_ms, retest_selected,
    select_issue, set_lane, set_panel, set_triage,
};
use crate::App;
use ui::listing as table;
use ui::{self, Held, Item, Kind, Size, Tokens, grid, space, text as role, text_w};

/// A column of the issue table. The title column takes the room the others leave.
struct IssueCol {
    id: &'static str,
    title: &'static str,
    col: grid::Col<'static>,
}

const fn issue_col(id: &'static str, col: grid::Col<'static>) -> IssueCol {
    IssueCol {
        id,
        title: col.title,
        col,
    }
}

/// The columns, the ones that leave a narrow table by the priority their `drops` gives: CWE
/// first, then Updated, Host, Due, Status, Lane.
const COLS: [IssueCol; 8] = [
    issue_col("severity", grid::Col::text("Severity", 96.0)),
    issue_col("title", grid::Col::fill("Title", 120.0)),
    issue_col("host", grid::Col::text("Host", 184.0).drops(4)),
    issue_col("cwe", grid::Col::text("CWE", 96.0).drops(6)),
    issue_col("lane", grid::Col::text("Lane", 104.0).drops(1)),
    issue_col("status", grid::Col::text("Status", 112.0).drops(2)),
    issue_col("due", grid::Col::num("Due", 104.0).drops(3)),
    issue_col("updated", grid::Col::num("Updated", 136.0).drops(5)),
];
pub(super) const NCOLS: usize = COLS.len();
const TITLE_COL: usize = 1;
pub(super) const DEFAULT_COLS: [bool; NCOLS] = [true, true, true, false, true, true, true, false];
/// The checkbox column: the inset, the box, a cell's padding.
const CHECK_W: f32 = 44.0;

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
    let mut lanes = ui::option_list("findings-filter-lane", "Lane");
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
    let cols: Vec<ui::Column<'_>> = COLS
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != TITLE_COL)
        .map(|(i, c)| ui::Column {
            id: c.id,
            title: c.title,
            shown: f.columns[i],
        })
        .collect();
    ui::popover_panel(
        "findings-columns-panel",
        "findings-columns",
        "Table settings",
    )
    .width(space::XXL * 7.0)
    .child(ui::table_settings(
        cx,
        "findings-col",
        &cols,
        |app: &mut App, _, i| {
            // The title column is not listed.
            let at = if i >= TITLE_COL { i + 1 } else { i };
            if let Some(slot) = app.findings.columns.get_mut(at) {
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

fn toolbar(app: &App, cx: &Cx, width: f32, visible: usize) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let f = &app.findings;
    let search_w = (width * 0.36).clamp(200.0, 360.0);
    let search = ui::field(
        cx,
        "findings-search",
        "Search issues",
        f.issues_search.clone(),
    )
    .placeholder("Search title, CWE, host, path…")
    .on_change(|app: &mut App, _, v| app.findings.issues_search = v)
    .build(cx)
    .w(search_w);
    let count_words = if visible == f.issues.len() {
        ui::count_label(visible, "issue", "issues")
    } else {
        format!("{visible} of {}", f.issues.len())
    };
    let count_w = text_w(tk.text.label.size, &count_words) + space::XS;
    let count = role::label(t, count_words)
        .key("findings-count")
        .tabular_nums();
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
    ui::toolbar("findings-issues-bar", width)
        .start(Item::new(search, search_w))
        .end(Item::new(count, count_w))
        .filter(
            cx,
            "findings-filter",
            f.active_filters(),
            |app: &mut App, on| set_panel(app, Panel::Filter, on),
            filter,
        )
        .table_settings(
            cx,
            "findings-columns",
            |app: &mut App, on| set_panel(app, Panel::Columns, on),
            columns,
        )
        .more(mark("Mark checked confirmed", "confirmed"))
        .more(mark("Mark checked false positive", "false_positive"))
        .more(mark("Mark checked fixed", "fixed"))
        .more(MenuOption::separator())
        .more(lane("Mark checked exploited", FindingLane::Exploited))
        .more(lane("Mark checked not exploitable", FindingLane::Refuted))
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
        .more(
            MenuOption::new("Export report…")
                .icon(Builtin::Download)
                .on_press(|app: &mut App, _| export::open(app)),
        )
        .build(app, cx)
}

fn issue_menu_items(app: &App) -> Vec<MenuOption<App>> {
    let Some(id) = app.findings.issue_menu_row.clone() else {
        return Vec::new();
    };
    let mut marks = Vec::new();
    for state in TRIAGE_STATES {
        let id = id.clone();
        marks.push(
            MenuOption::new(triage_label(state))
                .on_press(move |app: &mut App, _| set_triage(app, vec![id.clone()], state)),
        );
    }
    let current = app
        .findings
        .issues
        .iter()
        .find(|i| i.finding.id == id)
        .map(|i| i.lane);
    let lanes = FindingLane::ALL
        .iter()
        .map(|&lane| {
            let id = id.clone();
            MenuOption::new(lane_label(lane))
                .disabled(current == Some(lane))
                .on_press(move |app: &mut App, _| set_lane(app, vec![id.clone()], lane))
        })
        .collect();
    let del = id.clone();
    vec![
        MenuOption::new("Edit")
            .icon(Builtin::Pencil)
            .on_press(|app: &mut App, _| edit::edit_selected(app)),
        MenuOption::new("Retest")
            .icon(Builtin::Refresh)
            .disabled(app.findings.retest_busy)
            .on_press(|app: &mut App, _| retest_selected(app)),
        MenuOption::new("Mark as").submenu(marks),
        MenuOption::new("Lane").submenu(lanes),
        MenuOption::separator(),
        MenuOption::new("Delete")
            .icon(Builtin::Trash)
            .danger(true)
            .on_press(move |app: &mut App, _| delete_issues(app, vec![del.clone()])),
    ]
}

/// The model's columns of this frame: the checkbox, then each one shown (the title always).
fn shown_cols(columns: &[bool; NCOLS]) -> Vec<usize> {
    (0..NCOLS)
        .filter(|&i| i == TITLE_COL || columns[i])
        .collect()
}

/// The cells of the issue at place `at`, one per column of `shown` after the checkbox's.
fn issue_cells(
    app: &App,
    cx: &Cx,
    issue: &IssueRow,
    shown: &[usize],
    ink: &grid::Ink,
) -> Vec<Option<El<App>>> {
    let t = cx.theme();
    let f = &app.findings;
    let id = issue.finding.id.clone();
    let check = ui::checkbox(
        format!("findings-chk-{id}"),
        format!("Check {}", issue.finding.title),
    )
    .hide_label()
    .state(f.checked.contains(&id))
    .on_change(move |app: &mut App, _, c| {
        if c.is_on() {
            app.findings.checked.insert(id.clone());
        } else {
            app.findings.checked.remove(&id);
        }
    })
    .build(cx);
    let now = now_ms();
    let mut cells = vec![Some(check)];
    cells.extend(shown.iter().map(|&ci| {
        Some(match COLS[ci].id {
            "severity" => ui::tag(
                cx,
                SEVERITIES[severity_bucket(&issue.finding.severity)],
                ui::tool::severity_tone(&issue.finding.severity),
            ),
            "title" => grid::words(ink, issue.finding.title.clone(), ink.body),
            "host" => {
                let host = issue.location_label();
                grid::data(ink, host.clone(), ink.body).tooltip(host)
            }
            "cwe" => grid::data(ink, issue.finding.vuln_class.clone(), ink.body)
                .tooltip(issue.finding.vuln_class.clone()),
            "lane" => ui::tag(cx, lane_label(issue.lane), lane_tone(issue.lane)),
            "status" => grid::words(ink, triage_label(&issue.triage_state), ink.body),
            "due" => match due_of(issue, &f.sla, now) {
                Some((day, overdue)) => {
                    grid::data(ink, day, if overdue { t.colors.danger } else { ink.body })
                        .text_align(TextAlign::End)
                        .tooltip(due_words(issue, &f.sla, now).unwrap_or_default())
                }
                None => grid::data(ink, String::new(), ink.muted),
            },
            _ => grid::data(ink, ui::utc_stamp(issue.updated_ms), ink.muted)
                .text_align(TextAlign::End),
        })
    }));
    cells
}

/// The grid of `listing`, `width` wide: the head with its select-all box, a row per listed
/// issue, the empty state under the head when none is listed.
fn table(app: &App, cx: &Cx, listing: Rc<Held<Listing>>, width: f32) -> El<App> {
    let t = cx.theme();
    let f = &app.findings;
    let shown = Rc::new(shown_cols(&f.columns));
    let cols: Rc<[grid::Col<'static>]> = std::iter::once(grid::Col::text("", CHECK_W))
        .chain(shown.iter().map(|&i| COLS[i].col))
        .collect();
    let head: table::HeadFn<App> = {
        let (cols, listing) = (Rc::clone(&cols), Rc::clone(&listing));
        Rc::new(move |app: &App, cx: &Cx| {
            let ink = grid::Ink::of(cx.theme());
            let all = listing.all_in(&app.findings.checked);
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
            // The box sits in the head's first column, which has no title.
            grid::Table::new(&ink, &cols)
                .fit(width)
                .head()
                .fill(ui::color::island(cx.theme()))
                .child(
                    weft::row()
                        .absolute()
                        .left(ink.inset)
                        .top(0.0)
                        .bottom(0.0)
                        .align(weft::Align::Center)
                        .child(select_all),
                )
        })
    };
    let body = if listing.is_empty() {
        let words = if f.issues.is_empty() {
            (
                "findings-issues-empty",
                "No findings yet",
                "The one being written shows here once saved.",
            )
        } else {
            (
                "findings-filtered-empty",
                "No issues match",
                "Clear the search or turn severities and states back on in Filter.",
            )
        };
        weft::col()
            .w_full()
            .h_full()
            .child(head(app, cx))
            .child(ui::empty_state(cx, words.0, words.1, Some(words.2), None))
    } else {
        let row: table::RowFn<App> = {
            let (cols, listing, shown) = (Rc::clone(&cols), Rc::clone(&listing), Rc::clone(&shown));
            Rc::new(move |app: &App, cx: &Cx, r: usize| {
                let ink = grid::Ink::of(cx.theme());
                let Some(issue) = listing
                    .rows
                    .get(r)
                    .and_then(|&at| app.findings.issues.get(at))
                else {
                    return el();
                };
                let id = issue.finding.id.clone();
                let chosen = app.findings.selected_id.as_deref() == Some(id.as_str());
                let cells = issue_cells(app, cx, issue, &shown, &ink);
                let (pick, menu) = (id.clone(), id);
                grid::Table::new(&ink, &cols)
                    .fit(width)
                    .row(chosen, cells)
                    .cursor(Cursor::Pointer)
                    .on_press_with(move |app: &mut App, act| {
                        act.focus(GRID_KEY);
                        select_issue(app, pick.clone());
                    })
                    .on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                        select_issue(app, menu.clone());
                        app.findings.issue_menu_row = Some(menu.clone());
                        app.findings.issue_menu.open_at(ev.at);
                    })
            })
        };
        let grid = table::grid(
            cx,
            table::Grid {
                key: GRID_KEY,
                row_key: "findings-row-",
                label: "Findings",
                listing: Rc::clone(&listing),
                columns: cols.len(),
                head,
                row,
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
    ui::part("findings-list").body([body]).build(t)
}

const GRID_KEY: &str = "findings-issue-grid";

/// Space on the chosen row ticks or unticks its box.
fn toggle_check(app: &mut App, id: &str) {
    if !app.findings.checked.remove(id) {
        app.findings.checked.insert(id.to_string());
    }
}

pub(super) fn view(app: &App, cx: &Cx, size: Size, width: f32) -> El<App> {
    let f = &app.findings;
    let listing = f.issue_listing();
    let toolbar = toolbar(app, cx, width, listing.len());

    let content = if let Some(stand_in) = issues_placeholder(app, cx) {
        stand_in
    } else if f.issues.is_empty() && f.draft.is_none() {
        ui::empty_state(
            cx,
            "findings-issues-empty",
            "No findings yet",
            Some(
                "Findings come from scanner verification, agent PoC replay, scan ingestion and promoted passive alerts, or write one yourself.",
            ),
            Some(
                ui::button(cx, "findings-empty-new", "New finding", Kind::Quiet)
                    .icon(Builtin::Plus)
                    .on_press(|app: &mut App, _| edit::new_finding(app))
                    .build(cx),
            ),
        )
    } else {
        let issue = f.selected_issue();
        Master {
            key: "findings",
            share: 0.5,
            list_px: None,
            size,
            width,
            list: (&f.issues_split, |s| &mut s.findings.issues_split),
            detail: (&f.issues_detail_split, |s| {
                &mut s.findings.issues_detail_split
            }),
        }
        .build(
            app,
            cx,
            |w| table(app, cx, Rc::clone(&listing), w),
            |w| match &f.draft {
                Some(draft) => edit::part(app, cx, Size::of(w), draft),
                None => detail::part(app, cx, w),
            },
            |w| {
                issue
                    .filter(|_| f.draft.is_none())
                    .and_then(|issue| evidence::part(app, cx, w, issue, true))
            },
        )
        .w_full()
        .grow(1.0)
        .h(0.0)
    };

    weft::col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(toolbar)
        .child(content)
}
