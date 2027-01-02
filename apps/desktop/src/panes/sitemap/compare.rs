//! The Site map's Compare section: the places two accounts, or two spans of dates, saw in
//! History, as those only one of them visited and those that answered differently. It reads
//! the rows the map already holds, off the UI thread, and sends nothing.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Arc;

use weft::kit::Tone;
use weft::{Act, Align, Cursor, Cx, El, col, list, row};

use super::{MapFilter, SiteMapRow, keeps, load_chosen, origin_label, path_segments};
use crate::App;
use crate::panes::history::format_bytes;
use crate::panes::message::{Message, Part};
use crate::panes::privacy::Date;
use crate::panes::{authz, comparer, filter_form};
use ui::{self, FadeScroll, Kind, Tokens, grid, space};

const DAY_MS: i64 = 86_400_000;

/// Two answers of one place are of a clearly different size when they are more than a fifth of
/// the larger one apart, and at least this many bytes.
const SIZE_APART: u64 = 256;

// ---- What is compared --------------------------------------------------------------------

/// Whose exchanges a side takes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
enum Who {
    #[default]
    Everyone,
    NoAccount,
    Account(String),
}

/// A side as the person fills it in. A date left empty is open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Side {
    who: Who,
    from: String,
    to: String,
}

/// A side with its dates read: from `from_ms`, up to and without `until_ms`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Span {
    who: Who,
    from_ms: Option<i64>,
    until_ms: Option<i64>,
}

/// A date as typed: empty is none, and `Err` is no date.
fn date(words: &str) -> Result<Option<Date>, ()> {
    if words.trim().is_empty() {
        return Ok(None);
    }
    Date::parse(words).map(Some).ok_or(())
}

impl Side {
    fn span(&self) -> Result<Span, ()> {
        Ok(Span {
            who: self.who.clone(),
            from_ms: date(&self.from)?.map(|d| d.days() * DAY_MS),
            until_ms: date(&self.to)?.map(|d| (d.days() + 1) * DAY_MS),
        })
    }
}

impl Span {
    fn takes(&self, row: &SiteMapRow) -> bool {
        (match &self.who {
            Who::Everyone => true,
            Who::NoAccount => row.account.is_empty(),
            Who::Account(name) => row.account == *name,
        }) && self.from_ms.is_none_or(|from| row.timestamp_ms >= from)
            && self.until_ms.is_none_or(|until| row.timestamp_ms < until)
    }
}

/// The branch of the map that is compared.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Branch {
    scheme: &'static str,
    host: String,
    path: String,
}

impl Branch {
    fn holds(&self, row: &SiteMapRow) -> bool {
        if row.scheme != self.scheme || row.host != self.host {
            return false;
        }
        let within = path_segments(&self.path);
        within.is_empty() || path_segments(&row.path).starts_with(&within)
    }
}

/// Everything a comparison is made from besides the rows.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Question {
    left: Span,
    right: Span,
    branch: Option<Branch>,
    filter: MapFilter,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Group {
    #[default]
    OnlyLeft,
    OnlyRight,
    Different,
}

impl Group {
    const ALL: [Group; 3] = [Group::OnlyLeft, Group::OnlyRight, Group::Different];

    fn index(self) -> usize {
        self as usize
    }

    fn label_key(self) -> &'static str {
        match self {
            Group::OnlyLeft => "sitemap.compare.only_left",
            Group::OnlyRight => "sitemap.compare.only_right",
            Group::Different => "sitemap.compare.different",
        }
    }

    fn note_key(self) -> &'static str {
        match self {
            Group::OnlyLeft => "sitemap.compare.only_left.note",
            Group::OnlyRight => "sitemap.compare.only_right.note",
            Group::Different => "sitemap.compare.different.note",
        }
    }

    fn none_key(self) -> &'static str {
        match self {
            Group::OnlyLeft => "sitemap.compare.only_left.none",
            Group::OnlyRight => "sitemap.compare.only_right.none",
            Group::Different => "sitemap.compare.different.none",
        }
    }
}

/// The exchange that stands for a place on one side.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Seen {
    id: i64,
    status: u16,
    size: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Place {
    method: String,
    /// As the map names it.
    origin: String,
    /// As [`shape`] gives it.
    path: String,
    left: Option<Seen>,
    right: Option<Seen>,
    /// The request to check access with: one that Authorization can, answered with success.
    check: Option<authz::Picked>,
}

impl Place {
    fn same_place(&self, other: &Place) -> bool {
        self.method == other.method && self.origin == other.origin && self.path == other.path
    }

    fn side(&self, left: bool) -> Option<&Seen> {
        if left {
            self.left.as_ref()
        } else {
            self.right.as_ref()
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Compared {
    /// By [`Group`], each in the order of the map.
    groups: [Vec<Place>; 3],
    /// How many places of each group the map's filter hides.
    hidden: [usize; 3],
    /// The places both sides saw with the same answer.
    same: usize,
    /// How many exchanges each side has, whatever the filter hides.
    left: usize,
    right: usize,
    /// The places are of one origin.
    one_origin: bool,
}

/// How much an exchange says about its place: an answer over "not changed", over none.
fn says(row: &SiteMapRow) -> u8 {
    match row.status_code {
        0 => 0,
        304 => 1,
        _ => 2,
    }
}

/// The one of `rows` that says the most, the newest of those.
fn best<'a>(rows: impl IntoIterator<Item = &'a SiteMapRow>) -> Option<&'a SiteMapRow> {
    rows.into_iter().max_by_key(|row| (says(row), row.id))
}

/// The pairs of one place that answered differently. Every address both sides asked for is held
/// against itself, so that `/orders/1` refused to one of them is not covered by an `/orders/2`
/// both may read; the newest of any address are compared when they share none.
fn differing<'a>(
    left: &[&'a SiteMapRow],
    right: &[&'a SiteMapRow],
) -> Vec<(&'a SiteMapRow, &'a SiteMapRow)> {
    fn by_address<'a>(rows: &[&'a SiteMapRow]) -> HashMap<&'a str, &'a SiteMapRow> {
        let mut held: HashMap<&str, &SiteMapRow> = HashMap::new();
        for row in rows.iter().copied() {
            held.entry(row.path.as_str())
                .and_modify(|best| {
                    if (says(row), row.id) > (says(best), best.id) {
                        *best = row;
                    }
                })
                .or_insert(row);
        }
        held
    }
    let other = by_address(right);
    let mut pairs: Vec<_> = by_address(left)
        .into_iter()
        .filter_map(|(path, l)| Some((l, *other.get(path)?)))
        .collect();
    if pairs.is_empty() {
        pairs.extend(best(left.iter().copied()).zip(best(right.iter().copied())));
    }
    pairs.retain(|(l, r)| differ(l, r));
    pairs
}

/// What a place is named by: its path with `{id}` and the like for numbers and ids, and the
/// names of its parameters, as `/index.php?action=a` may be another page than `/index.php`.
fn shape(address: &str) -> String {
    let address = address.split('#').next().unwrap_or_default();
    let (path, query) = address.split_once('?').unwrap_or((address, ""));
    let mut shape = domain::fold_path_template(path).template;
    // A parameter without a name is a value: a number that keeps a file from being cached.
    let mut names: Vec<&str> = query
        .split('&')
        .filter_map(|part| part.split_once('='))
        .map(|(name, _)| name)
        .collect();
    names.sort_unstable();
    names.dedup();
    for (at, name) in names.into_iter().enumerate() {
        shape.push(if at == 0 { '?' } else { '&' });
        shape.push_str(name);
    }
    shape
}

fn differ(l: &SiteMapRow, r: &SiteMapRow) -> bool {
    // "Not changed" stands for the answer the browser already had.
    let unchanged = |a: &SiteMapRow, b: &SiteMapRow| {
        a.status_code == 304 && matches!(b.status_code, 200..=299 | 304)
    };
    if unchanged(l, r) || unchanged(r, l) {
        return false;
    }
    if l.status_code != r.status_code || l.mime != r.mime {
        return true;
    }
    match (l.size, r.size) {
        (Some(a), Some(b)) => a.abs_diff(b) >= SIZE_APART && a.abs_diff(b) > a.max(b) / 5,
        _ => false,
    }
}

fn compare(rows: &[SiteMapRow], ask: &Question) -> Compared {
    type Sides<'a> = [Vec<&'a SiteMapRow>; 2];
    let needle = ask.filter.text.trim().to_ascii_lowercase();
    let mut out = Compared::default();
    let mut places: HashMap<(&str, &str, &str, String), Sides> = HashMap::new();
    for row in rows {
        let (left, right) = (ask.left.takes(row), ask.right.takes(row));
        // What a rule of Penta's answered says nothing of the site.
        if row.answered_by_penta
            || !(left || right)
            || ask.branch.as_ref().is_some_and(|b| !b.holds(row))
        {
            continue;
        }
        out.left += usize::from(left);
        out.right += usize::from(right);
        let key = (
            row.scheme,
            row.host.as_str(),
            row.method.as_str(),
            shape(&row.path),
        );
        let sides = places.entry(key).or_default();
        if left {
            sides[0].push(row);
        }
        if right {
            sides[1].push(row);
        }
    }
    let mut origins = places.keys().map(|(scheme, host, ..)| (*scheme, *host));
    let first = origins.next();
    out.one_origin = origins.all(|origin| Some(origin) == first);

    let seen = |row: &SiteMapRow| Seen {
        id: row.id,
        status: row.status_code,
        size: row.size,
    };
    // Only now: an answer the filter hides was still a visit.
    let passes = |row: &SiteMapRow| keeps(row, &ask.filter, &needle);
    let checkable = |row: &&SiteMapRow| {
        (200..300).contains(&row.status_code)
            && row.in_scope
            && !row.response_cut
            && !authz::is_static(&row.path)
    };
    for ((scheme, host, method, path), [left, right]) in places {
        let (group, shown) = if right.is_empty() {
            let row = best(left.iter().copied().filter(|row| passes(row)));
            (Group::OnlyLeft, row.map(|l| (Some(l), None)))
        } else if left.is_empty() {
            let row = best(right.iter().copied().filter(|row| passes(row)));
            (Group::OnlyRight, row.map(|r| (None, Some(r))))
        } else {
            let pairs = differing(&left, &right);
            if pairs.is_empty() {
                out.same += usize::from(left.iter().chain(&right).any(|row| passes(row)));
                continue;
            }
            let pair = pairs
                .into_iter()
                .filter(|(l, r)| passes(l) || passes(r))
                .max_by_key(|(l, r)| (says(l).min(says(r)), l.id));
            (Group::Different, pair.map(|(l, r)| (Some(l), Some(r))))
        };
        let Some((l, r)) = shown else {
            out.hidden[group.index()] += 1;
            continue;
        };
        let check = [l, r]
            .into_iter()
            .flatten()
            .find(checkable)
            .or_else(|| best(left.iter().chain(&right).copied().filter(checkable)));
        out.groups[group.index()].push(Place {
            method: method.to_string(),
            origin: origin_label(scheme, host),
            path,
            left: l.map(seen),
            right: r.map(seen),
            check: check.map(|row| authz::Picked {
                id: row.id,
                method: row.method.clone(),
                host: row.host.clone(),
            }),
        });
    }
    for group in &mut out.groups {
        group.sort_by(|a, b| (&a.origin, &a.path, &a.method).cmp(&(&b.origin, &b.path, &b.method)));
    }
    out
}

// ---- State -------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Chosen {
    at: usize,
    left: bool,
}

#[derive(Default)]
pub(super) struct State {
    left: Side,
    right: Side,
    /// The sides have their first values, or what the person chose before those came.
    begun: bool,
    /// The account list that is open: the left side's or the right one's.
    open: Option<bool>,
    accounts: Vec<String>,
    group: Group,
    result: Option<Rc<Compared>>,
    failed: bool,
    loading: bool,
    /// Something changed while the sides were being compared.
    stale: bool,
    /// The line of the shown group that is chosen, and which side's exchange is shown.
    chosen: Option<Chosen>,
    /// The two exchanges of the line are being read for Comparer.
    opening: bool,
}

impl State {
    fn shown(&self) -> &[Place] {
        self.result
            .as_ref()
            .map_or(&[], |r| &r.groups[self.group.index()])
    }

    /// The requests of the lines shown that access can be checked with.
    fn to_check(&self) -> impl Iterator<Item = &authz::Picked> {
        self.shown().iter().filter_map(|place| place.check.as_ref())
    }

    /// How many places of the shown group the map's filter hides.
    fn hidden(&self) -> usize {
        self.result
            .as_ref()
            .map_or(0, |r| r.hidden[self.group.index()])
    }

    fn chosen_place(&self) -> Option<&Place> {
        self.shown().get(self.chosen?.at)
    }

    /// The exchange the chosen line shows.
    pub(super) fn exchange(&self) -> Option<i64> {
        let place = self.chosen_place()?;
        place.side(self.chosen?.left).map(|seen| seen.id)
    }

    pub(super) fn close(&mut self) {
        self.chosen = None;
    }

    fn take(&mut self, result: Compared) {
        let was = self.chosen_place().cloned();
        self.result = Some(Rc::new(result));
        self.chosen = was.zip(self.chosen).and_then(|(was, chosen)| {
            let at = self.shown().iter().position(|p| p.same_place(&was))?;
            Some(Chosen { at, ..chosen })
        });
    }
}

/// The sides and the group to begin with: the first two accounts, or this week against all
/// before it.
fn first_sides(accounts: &[String], now_ms: i64) -> (Side, Side, Group) {
    let (mut left, mut right) = (Side::default(), Side::default());
    if let [first, second, ..] = accounts {
        left.who = Who::Account(first.clone());
        right.who = Who::Account(second.clone());
        return (left, right, Group::OnlyLeft);
    }
    let today = Date::from_ms(now_ms);
    left.to = iso(today.add_days(-7));
    right.from = iso(today.add_days(-6));
    (left, right, Group::OnlyRight)
}

fn iso(d: Date) -> String {
    format!("{:04}-{:02}-{:02}", d.y, d.m, d.d)
}

fn side_mut(app: &mut App, left: bool) -> &mut Side {
    let s = &mut app.sitemap.compare;
    if left { &mut s.left } else { &mut s.right }
}

fn edit(app: &mut App, left: bool, f: impl FnOnce(&mut Side)) {
    f(side_mut(app, left));
    app.sitemap.compare.begun = true;
    refresh(app);
}

/// The section came on screen, or what it is made from changed: compare again.
pub(super) fn refresh(app: &mut App) {
    if !app.sitemap.on_compare() {
        return;
    }
    let rows = Arc::clone(&app.sitemap.rows);
    let branch = app.sitemap.selected_node().map(|node| Branch {
        scheme: node.scheme,
        host: node.host_port.clone(),
        path: node.path.clone(),
    });
    let filter = app.sitemap.filter.clone();
    let s = &mut app.sitemap.compare;
    // The fields say which date is wrong; the last result stays until it is right.
    let (Ok(left), Ok(right)) = (s.left.span(), s.right.span()) else {
        return;
    };
    if s.loading {
        s.stale = true;
        return;
    }
    s.loading = true;
    s.stale = false;
    let begin = (!s.begun && !rows.is_empty()).then(crate::host::now_ms);
    let mut ask = Question {
        left,
        right,
        branch,
        filter,
    };
    let compared = move || {
        let accounts = accounts(&rows);
        let first = begin.map(|now_ms| first_sides(&accounts, now_ms));
        if let Some((left, right, _)) = &first
            && let (Ok(left), Ok(right)) = (left.span(), right.span())
        {
            (ask.left, ask.right) = (left, right);
        }
        (accounts, first, compare(&rows, &ask))
    };
    let work = async move { tokio::task::spawn_blocking(compared).await };
    app.spawn(work, |app, _, result| {
        let s = &mut app.sitemap.compare;
        s.loading = false;
        s.failed = result.is_err();
        if let Ok((accounts, first, result)) = result {
            s.accounts = accounts;
            if let Some((left, right, group)) = first.filter(|_| !s.begun) {
                (s.left, s.right, s.group) = (left, right, group);
                s.begun = true;
            }
            s.take(result);
        }
        load_chosen(app);
        if app.sitemap.compare.stale {
            refresh(app);
        }
    });
}

/// The accounts the rows belong to, in name order.
fn accounts(rows: &[SiteMapRow]) -> Vec<String> {
    let names: std::collections::BTreeSet<&str> = rows
        .iter()
        .map(|row| row.account.as_str())
        .filter(|name| !name.is_empty())
        .collect();
    names.into_iter().map(str::to_string).collect()
}

fn show_group(app: &mut App, group: Group) {
    let s = &mut app.sitemap.compare;
    if s.group != group {
        s.group = group;
        s.chosen = None;
    }
    load_chosen(app);
}

/// Show the exchange of line `at`: the side asked for, or the one that has an exchange.
fn choose(app: &mut App, at: usize, left: bool) {
    let s = &mut app.sitemap.compare;
    let Some(place) = s.shown().get(at) else {
        return;
    };
    let left = place.side(left).map_or(!left, |_| left);
    s.chosen = Some(Chosen { at, left });
    load_chosen(app);
}

/// The answers of both sides of the chosen line, as Comparer's A and B.
fn open_in_comparer(app: &mut App) {
    let Some((left, right)) = app
        .sitemap
        .compare
        .chosen_place()
        .and_then(|p| Some((p.left.as_ref()?.id, p.right.as_ref()?.id)))
    else {
        return;
    };
    let Some(host) = app.host.clone() else { return };
    app.sitemap.compare.opening = true;
    let work = async move {
        Ok::<_, String>([
            host.history_detail(left).await?,
            host.history_detail(right).await?,
        ])
    };
    app.spawn(work, |app, act, result| {
        app.sitemap.compare.opening = false;
        match result {
            Ok(read) => {
                let [a, b] = read.map(|d| Message::from_detail(&d.detail, "Site map"));
                comparer::receive_pair(app, act, &a, &b, Part::Response);
            }
            Err(e) => {
                let words = app.format("sitemap.compare.not_read", &[("error", &e)]);
                app.toast(Tone::Danger, words);
            }
        }
    });
}

/// Give Authorization one request of every line shown that has one answered with success.
fn check_shown(app: &mut App, act: &mut Act) {
    let picked = app.sitemap.compare.to_check().cloned().collect();
    authz::take_requests(app, act, picked);
}

// ---- View --------------------------------------------------------------------------------

/// The most a choice of a side takes.
const CONTROL_W: f32 = 200.0;
/// What the two sides, the groups and three places take over the chosen place's messages.
pub(super) const LEAST_H: f32 = 352.0;

fn who_select(s: &State, cx: &Cx, left: bool) -> El<App> {
    let side = if left { &s.left } else { &s.right };
    let mut choices = vec![Who::Everyone];
    if !s.accounts.is_empty() {
        choices.push(Who::NoAccount);
        choices.extend(s.accounts.iter().cloned().map(Who::Account));
    }
    // An account whose exchanges were deleted stays named while it is chosen.
    if !choices.contains(&side.who) {
        choices.push(side.who.clone());
    }
    let words: Vec<String> = choices
        .iter()
        .map(|who| match who {
            Who::Everyone => cx.text("sitemap.compare.everyone").to_string(),
            Who::NoAccount => cx.text("sitemap.compare.no_account").to_string(),
            Who::Account(name) => ui::text::sanitize_display(name.as_str()),
        })
        .collect();
    let (key, label) = if left {
        ("sitemap-compare-left", "sitemap.compare.left_account")
    } else {
        ("sitemap-compare-right", "sitemap.compare.right_account")
    };
    ui::select(key, cx.text(label))
        .options(words)
        .selected(choices.iter().position(|who| *who == side.who))
        .open(s.open == Some(left))
        .on_open(move |app: &mut App, on| {
            app.sitemap.compare.open = on.then_some(left);
        })
        .on_choose(move |app, i| {
            if let Some(who) = choices.get(i).cloned() {
                edit(app, left, |side| side.who = who);
            }
        })
        .build(cx)
}

fn date_field(s: &State, cx: &Cx, left: bool, from: bool) -> El<App> {
    let side = if left { &s.left } else { &s.right };
    let value = if from { &side.from } else { &side.to };
    let (key, label) = match (left, from) {
        (true, true) => ("sitemap-compare-left-from", "sitemap.compare.left_from"),
        (true, false) => ("sitemap-compare-left-to", "sitemap.compare.left_to"),
        (false, true) => ("sitemap-compare-right-from", "sitemap.compare.right_from"),
        (false, false) => ("sitemap-compare-right-to", "sitemap.compare.right_to"),
    };
    ui::field(cx, key, cx.text(label), value)
        .placeholder(cx.text(if from {
            "sitemap.compare.from"
        } else {
            "sitemap.compare.to"
        }))
        .invalid(date(value).is_err())
        .on_change(move |app: &mut App, _, v| {
            edit(app, left, |side| {
                if from {
                    side.from = v;
                } else {
                    side.to = v;
                }
            });
        })
        .build(cx)
}

fn sides_form(s: &State, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let form = filter_form::Form::of(cx, width);
    let line = |left: bool| {
        let (key, name) = if left {
            ("sitemap-compare-left-line", "sitemap.compare.left")
        } else {
            ("sitemap-compare-right-line", "sitemap.compare.right")
        };
        let control = row()
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            // As wide as each other, so that the two lines stand in columns.
            .children(
                [
                    who_select(s, cx, left),
                    date_field(s, cx, left, true),
                    date_field(s, cx, left, false),
                ]
                .map(|control| control.w(0.0).grow(1.0).min_w(0.0).max_w(CONTROL_W)),
            );
        filter_form::line(cx, form, key, cx.text(name), control)
    };
    let wrong = [&s.left.from, &s.left.to, &s.right.from, &s.right.to]
        .iter()
        .any(|words| date(words).is_err());
    let hint = if wrong {
        Some((cx.text("sitemap.compare.bad_date"), t.colors.danger))
    } else {
        s.accounts
            .is_empty()
            .then(|| (cx.text("sitemap.compare.no_accounts"), t.colors.text_muted))
    };
    col()
        .key("sitemap-compare-sides")
        .w_full()
        .shrink(0.0)
        .pad(tk.inset)
        .gap(tk.gap)
        .child(line(true))
        .child(line(false))
        .children(hint.map(|(words, color)| ui::text::caption(t, words).color(color)))
}

fn columns<'c>(cx: &'c Cx) -> [grid::Col<'c>; 4] {
    [
        grid::Col::text(cx.text("ui.method"), 80.0).drops(2),
        grid::Col::fill(cx.text("ui.path"), 140.0),
        grid::Col::text(cx.text("sitemap.compare.left"), 120.0),
        grid::Col::text(cx.text("sitemap.compare.right"), 120.0),
    ]
}

/// The status and the size a side answered with.
fn answer_words(cx: &Cx, seen: &Seen) -> String {
    if seen.status == 0 {
        return cx.text("sitemap.status.no_response").to_string();
    }
    match format_bytes(seen.size) {
        size if size.is_empty() => seen.status.to_string(),
        size => format!("{} · {size}", seen.status),
    }
}

fn place_row(
    cx: &Cx,
    at: usize,
    place: &Place,
    with_origin: bool,
    chosen: Option<Chosen>,
    room: f32,
) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::of(t);
    let cols = columns(cx);
    let here = chosen.filter(|c| c.at == at);
    let path = if with_origin {
        format!("{}{}", place.origin, place.path)
    } else {
        place.path.clone()
    };
    let side = |left: bool| {
        let Some(seen) = place.side(left) else {
            return grid::data(&ink, "—", ink.muted);
        };
        let shown = here.is_some_and(|c| c.left == left);
        let color = if shown { ink.body } else { ink.muted };
        grid::data(&ink, answer_words(cx, seen), color)
            .key(format!(
                "sitemap-compare-{}-{at}",
                if left { "left" } else { "right" }
            ))
            .cursor(Cursor::Pointer)
            .on_press(move |app: &mut App| choose(app, at, left))
    };
    grid::Table::new(&ink, &cols)
        .fit(room)
        .row(
            here.is_some(),
            [
                Some(grid::data(&ink, place.method.clone(), ink.body)),
                Some(grid::mono(&ink, path.clone(), ink.body).tooltip(path)),
                Some(side(true)),
                Some(side(false)),
            ],
        )
        .key(format!("sitemap-compare-row-{at}"))
        .cursor(Cursor::Pointer)
        .on_press(move |app: &mut App| choose(app, at, true))
        .on_double_click(move |app: &mut App| {
            choose(app, at, true);
            open_in_comparer(app);
        })
}

fn places_list(s: &State, cx: &Cx, result: &Rc<Compared>, width: f32) -> El<App> {
    let t = cx.theme();
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let cols = columns(cx);
    let (result, group, chosen) = (Rc::clone(result), s.group.index(), s.chosen);
    let rows = list(
        "sitemap-compare-list",
        result.groups[group].len(),
        |i| format!("sitemap-compare-row-{i}"),
        move |_app: &App, cx: &Cx, i| {
            let place = &result.groups[group][i];
            place_row(cx, i, place, !result.one_origin, chosen, width)
        },
    );
    col()
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(
            grid::Table::new(&ink, &cols)
                .fit(width)
                .strip(t, "sitemap-compare-head"),
        )
        .child(
            col()
                .w_full()
                .grow(1.0)
                .h(0.0)
                .fade_scroll_y(cx, "sitemap-compare-scroll", ui::Surface::Island)
                .child(rows.w_full()),
        )
}

fn hidden_words(s: &State, cx: &Cx) -> String {
    let n = s.hidden();
    cx.plural("sitemap.compare.hidden", n as f64, &[("count", &n)])
        .to_string()
}

/// What is shown in place of the list, when there is nothing to list.
fn nothing(s: &State, cx: &Cx) -> Option<El<App>> {
    let words = match &s.result {
        _ if s.failed => cx.text("sitemap.compare.failed").to_string(),
        None => cx.text("sitemap.compare.comparing").to_string(),
        Some(_) if s.shown().is_empty() && s.hidden() > 0 => hidden_words(s, cx),
        Some(r) if r.left == 0 && r.right == 0 => cx.text("sitemap.compare.both_empty").to_string(),
        Some(r) if r.left == 0 => cx.text("sitemap.compare.left_empty").to_string(),
        Some(r) if r.right == 0 => cx.text("sitemap.compare.right_empty").to_string(),
        Some(_) if s.shown().is_empty() => cx.text(s.group.none_key()).to_string(),
        Some(_) => return None,
    };
    // A side with nothing leaves the other's places, which its group still lists.
    if !s.failed && !s.shown().is_empty() {
        return None;
    }
    Some(ui::empty_state(
        cx,
        "sitemap-compare-none",
        &words,
        None,
        None,
    ))
}

/// The section's part, `width` wide.
pub(super) fn part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let s = &app.sitemap.compare;
    let count = s.shown().len();
    let mut actions = Vec::new();
    if s.group == Group::Different && count > 0 {
        actions.push(
            ui::button(
                cx,
                "sitemap-compare-open",
                cx.text("sitemap.compare.open"),
                Kind::Quiet,
            )
            .disabled(s.chosen_place().is_none() || s.opening)
            .on_press(|app: &mut App, _| open_in_comparer(app))
            .build(cx),
        );
    }
    let to_check = s.to_check().count();
    if to_check > 0 {
        let words = cx.plural(
            "sitemap.compare.check",
            to_check as f64,
            &[("count", &to_check)],
        );
        actions.push(
            ui::button(cx, "sitemap-compare-check", &words, Kind::Quiet)
                .on_press(check_shown)
                .build(cx),
        );
    }
    let strip = ui::part::title_strip(
        t,
        "sitemap-compare-strip",
        Some(cx.text("sitemap.compare.title")),
        None,
        None,
        actions,
    );
    let groups = ui::segmented(
        "sitemap-compare-group",
        cx.text("sitemap.compare.groups"),
        Group::ALL.map(|group| {
            let n = s
                .result
                .as_ref()
                .map_or(0, |r| r.groups[group.index()].len());
            format!("{} {n}", cx.text(group.label_key()))
        }),
    )
    .selected(Some(s.group.index()))
    .on_select(|app: &mut App, _, i| {
        if let Some(group) = Group::ALL.get(i) {
            show_group(app, *group);
        }
    })
    .build(cx);
    let mut note = format!(
        "{} {}",
        cx.text(s.group.note_key()),
        cx.text("sitemap.compare.one_place")
    );
    if let Some(r) = s.result.as_ref().filter(|r| r.same > 0) {
        note.push(' ');
        note.push_str(&cx.plural("sitemap.compare.same", r.same as f64, &[("count", &r.same)]));
    }
    if count > 0 && s.hidden() > 0 {
        note.push(' ');
        note.push_str(&hidden_words(s, cx));
    }
    let choice = col()
        .w_full()
        .shrink(0.0)
        .pad_edges(weft::Edges {
            left: tk.inset,
            right: tk.inset,
            top: 0.0,
            bottom: tk.inset,
        })
        .gap(space::SM)
        .child(row().w_full().child(groups))
        .child(ui::text::caption(t, note).wrap(true).max_lines(4));
    let body = match (nothing(s, cx), &s.result) {
        (Some(words), _) => words,
        (None, Some(result)) => places_list(s, cx, result, width.max(240.0)),
        (None, None) => col(),
    };
    ui::part("sitemap-compare")
        .bar(strip)
        .body([sides_form(s, cx, width), choice, body])
        .build(t)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
