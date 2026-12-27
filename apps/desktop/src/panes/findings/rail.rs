//! The list column of Issues and of the queue: findings under headings, by severity or by
//! state, only the rows in sight built.

use std::rc::Rc;

use domain::FindingLane;
use weft::{Act, Align, Color, Cx, El, KeyEvent, ScrollState, col, el, list, row};

use super::IssueRow;
use super::model::{SEVERITIES, lane_bucket, severity_bucket};
use super::words::{lane_key, severity_key};
use crate::App;
use ui::listing as table;
use ui::{self, Held, Tokens, grid, space, text as role};

/// What the rail groups its findings by.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(super) enum GroupBy {
    #[default]
    Severity,
    State,
}

impl GroupBy {
    pub(super) const ALL: [GroupBy; 2] = [GroupBy::Severity, GroupBy::State];

    pub(super) fn key(self) -> &'static str {
        match self {
            GroupBy::Severity => "findings.field.severity",
            GroupBy::State => "findings.field.state",
        }
    }

    fn bucket(self, issue: &IssueRow) -> usize {
        match self {
            GroupBy::Severity => severity_bucket(&issue.finding.severity),
            GroupBy::State => lane_bucket(issue.lane),
        }
    }

    fn heading_key(self, bucket: usize) -> &'static str {
        match self {
            GroupBy::Severity => severity_key(SEVERITIES[bucket]),
            GroupBy::State => lane_key(FindingLane::ALL[bucket]),
        }
    }

    fn buckets(self) -> usize {
        match self {
            GroupBy::Severity => SEVERITIES.len(),
            GroupBy::State => FindingLane::ALL.len(),
        }
    }
}

/// A row of the rail: a heading with how many are under it, or the finding at a place in the
/// pane's issues.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Item {
    Group(GroupBy, usize, usize),
    Issue(usize),
}

pub(super) type Listing = table::Listing<Item>;

/// `places` (most severe first) under their headings.
pub(super) fn grouped(places: &[usize], issues: &[Rc<IssueRow>], by: GroupBy) -> Listing {
    let mut rows = Vec::with_capacity(places.len() + by.buckets());
    for bucket in 0..by.buckets() {
        let head = rows.len();
        rows.extend(
            places
                .iter()
                .filter(|&&at| by.bucket(&issues[at]) == bucket)
                .map(|&at| Item::Issue(at)),
        );
        let count = rows.len() - head;
        if count > 0 {
            rows.insert(head, Item::Group(by, bucket, count));
        }
    }
    Listing::new(rows, |item| match item {
        Item::Group(_, bucket, _) => format!("group-{bucket}"),
        Item::Issue(at) => issues[*at].finding.id.clone(),
    })
}

/// The first finding the listing holds, in the order it shows them.
pub(super) fn first(listing: &Listing) -> Option<usize> {
    listing.rows.iter().find_map(|item| match item {
        Item::Issue(at) => Some(*at),
        Item::Group(..) => None,
    })
}

/// Builds the row of the finding at a place in the pane's issues.
pub(super) type RowFn = Rc<dyn Fn(&App, &Cx, &IssueRow) -> El<App>>;

/// What a rail is made of: its key, its rows and how a row and a key act.
pub(super) struct Rail {
    pub key: &'static str,
    /// What a row's key starts with; the finding's id follows.
    pub row_key: &'static str,
    /// The list's spoken name, in the window's language.
    pub label: String,
    pub listing: Rc<Held<Listing>>,
    pub row: RowFn,
    pub chosen: Option<String>,
    pub choose: fn(&mut App, String),
    pub space: Option<fn(&mut App, &str)>,
}

fn group_head(cx: &Cx, name: &str, count: usize) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .w_full()
        .h(tk.control_h)
        .pad_xy(space::SM, 0.0)
        .gap(space::SM)
        .align(Align::Center)
        .child(role::label(t, name).color(t.colors.text_muted))
        .child(el().grow(1.0))
        .child(
            role::label(t, count.to_string())
                .color(t.colors.text_muted)
                .tabular_nums(),
        )
}

/// The rail's rows, building only those in sight; the arrows, Page Up and Down, Home and End
/// move the choice over the headings, Space acts on the chosen row.
pub(super) fn view(cx: &Cx, rail: Rail) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let two_lines = tk.control_h + space::LG;
    let group_h = tk.control_h;
    let count = rail.listing.len();
    let (key, row_key, scroll_key) = (rail.key, rail.row_key, rail.key.to_string());
    let held = Rc::clone(&rail.listing);
    let rows = Rc::clone(&rail.listing);
    let sizes = Rc::clone(&rail.listing);
    let build = Rc::clone(&rail.row);
    let mut out = list(
        key,
        count,
        move |i| match held.rows.get(i) {
            Some(Item::Issue(_)) => format!("{row_key}{}", held.id(i).unwrap_or_default()),
            _ => format!("{key}:{}", held.id(i).unwrap_or_default()),
        },
        move |app: &App, cx: &Cx, i| match rows.rows.get(i) {
            Some(&Item::Group(by, bucket, n)) => group_head(cx, cx.text(by.heading_key(bucket)), n),
            Some(&Item::Issue(at)) => app
                .findings
                .issues
                .get(at)
                .map_or_else(el, |issue| build(app, cx, issue)),
            None => el(),
        },
    )
    .label(rail.label)
    .estimate(move |i| match sizes.rows.get(i) {
        Some(Item::Group(..)) => group_h,
        _ => two_lines,
    })
    .w_full()
    .h_full()
    .pad_xy(space::SM, 0.0)
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .focusable()
    // The chosen row shows the focus.
    .focus_ring(Color::TRANSPARENT)
    .on_key_with({
        let listing = Rc::clone(&rail.listing);
        let (choose, space, chosen) = (rail.choose, rail.space, rail.chosen.clone());
        move |app: &mut App, act: &mut Act, ev: &KeyEvent| {
            let m = ev.mods;
            if m.alt || m.shift {
                act.view_unchanged();
                return false;
            }
            // The findings alone, with where each stands in the list.
            let found: Vec<usize> = (0..listing.len())
                .filter(|&i| matches!(listing.rows[i], Item::Issue(_)))
                .collect();
            let at = chosen
                .as_deref()
                .and_then(|id| listing.position(id))
                .and_then(|row| found.iter().position(|&i| i == row));
            let page = grid::page_rows(key, two_lines, 0.0);
            if let Some(to) = grid::nav_target(ev, at, found.len(), page) {
                let Some(id) = found.get(to).and_then(|&i| listing.id(i)) else {
                    act.view_unchanged();
                    return false;
                };
                if at == Some(to) {
                    act.view_unchanged();
                    return true;
                }
                choose(app, id.to_string());
                act.scroll_to_row(key, found[to], Align::Stretch);
                return true;
            }
            match (ev.key.as_str(), space, chosen.as_deref()) {
                ("Space" | " ", Some(space), Some(id)) if !m.cmd => {
                    space(app, id);
                    true
                }
                _ => {
                    act.view_unchanged();
                    false
                }
            }
        }
    })
    .on_scroll_with(move |_: &mut App, act: &mut Act, st: ScrollState| {
        if !ui::track(&scroll_key, &st) {
            act.view_unchanged();
        }
    });
    if let Some(id) = &rail.chosen {
        out = out.active_descendant(format!("{row_key}{id}"));
    }
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0)
        .child(out)
        .children(ui::fades_over(cx, key, ui::Surface::Rail, 0.0))
}
