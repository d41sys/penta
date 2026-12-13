//! The traffic grid: React's `TrafficGrid` columns in their order and formats, highlighted
//! rows tinted whole, many rows chosen at once, the keys, the row menu and the note editor.
//!
//! The grid is a virtual `list` of whole rows, each behind a `memo` whose version moves only
//! when its row was read again, its choice changed, the columns changed or the appearance
//! did. A frame that moves the selection builds the two rows that changed; the others are
//! kept as they were, layout and shaped text included.
//!
//! The columns fit the pane: while the default set is shown, the least needed leave first as
//! the pane narrows (never a half-cut column) and the URL takes what room is left. A set the
//! person chose stays whole and scrolls sideways when it is wider than the pane.

use std::collections::BTreeSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::Rc;

use penta_core::store::{TrafficQueryRow, TrafficSortColumn};
use penta_core::{TrafficScheme, TrafficState};
use weft::kit::{ContextMenu, MenuOption};
use weft::{
    Act, Align, Builtin, Color, ContextEvent, Cursor, Cx, El, Family, KeyEvent, Role, ScrollState,
    SortOrder, Theme, col, el, icon, list, memo, rich, row, span,
};

use super::filter::tool_name;
use super::{NoteEdit, State, actions};
use crate::App;
use crate::host::record_url;
use crate::panes::Pane;
use crate::theme;
use crate::ui::{self, Tokens, grid, grid::Ink};

/// Load the next page when the grid is this close to its end, px.
const NEAR_END: f32 = 600.0;

/// The grid's key: the list, `:r{id}` its rows, `:h:{column}` its header cells.
pub const KEY: &str = "history-grid";

/// A column of React's catalog (`HISTORY_COLUMNS`), its width, its store sort, whether it
/// shows by default (`DEFAULT_HISTORY_COLUMNS`) and how long it stays as the pane narrows (the
/// lowest leaves first).
pub struct Col {
    pub id: &'static str,
    pub title: &'static str,
    width: f32,
    pub sort: TrafficSortColumn,
    pub default_on: bool,
    keep: u8,
}

const fn c(
    id: &'static str,
    title: &'static str,
    width: f32,
    sort: TrafficSortColumn,
    default_on: bool,
    keep: u8,
) -> Col {
    Col {
        id,
        title,
        width,
        sort,
        default_on,
        keep,
    }
}

pub const COLS: [Col; 17] = [
    c("id", "#", 72.0, TrafficSortColumn::Id, true, 12),
    c("tool", "Tool", 90.0, TrafficSortColumn::Tool, true, 7),
    c("host", "Host", 168.0, TrafficSortColumn::Host, true, 8),
    c(
        "method",
        "Method",
        80.0,
        TrafficSortColumn::Method,
        true,
        10,
    ),
    c("url", "URL", 320.0, TrafficSortColumn::Url, true, 11),
    c(
        "params",
        "Params",
        64.0,
        TrafficSortColumn::Params,
        false,
        1,
    ),
    c("status", "Status", 90.0, TrafficSortColumn::Status, true, 9),
    c("length", "Length", 80.0, TrafficSortColumn::Length, true, 6),
    c("mime", "MIME", 80.0, TrafficSortColumn::Mime, true, 4),
    c(
        "extension",
        "Ext",
        60.0,
        TrafficSortColumn::Extension,
        false,
        1,
    ),
    c("title", "Title", 140.0, TrafficSortColumn::Title, true, 1),
    c("tls", "TLS", 52.0, TrafficSortColumn::Tls, false, 1),
    c(
        "version",
        "Version",
        96.0,
        TrafficSortColumn::Version,
        true,
        2,
    ),
    c("time", "Time", 96.0, TrafficSortColumn::Time, false, 2),
    c(
        "duration",
        "Duration",
        90.0,
        TrafficSortColumn::Duration,
        true,
        5,
    ),
    c("color", "Color", 64.0, TrafficSortColumn::Color, false, 3),
    c("note", "Note", 160.0, TrafficSortColumn::Note, true, 3),
];

pub const NOTE: usize = 16;
const URL: usize = 4;
/// The narrowest the URL column gets before a column leaves.
const URL_MIN: f32 = 160.0;

/// Which columns show, by place in [`COLS`].
pub type Shown = [bool; COLS.len()];

/// The chosen rows, the row the keys are on, and where a Shift range starts.
#[derive(Default)]
pub struct Selection {
    chosen: BTreeSet<i64>,
    active: Option<i64>,
    anchor: Option<i64>,
}

impl Selection {
    pub fn contains(&self, id: i64) -> bool {
        self.chosen.contains(&id)
    }

    /// Every chosen id, loaded or not.
    pub fn ids(&self) -> impl Iterator<Item = i64> + '_ {
        self.chosen.iter().copied()
    }

    /// The row the keys are on when it is chosen, else the first chosen.
    pub fn current(&self) -> Option<i64> {
        self.active
            .filter(|id| self.chosen.contains(id))
            .or_else(|| self.chosen.first().copied())
    }

    pub fn select_only(&mut self, id: i64) {
        self.chosen.clear();
        self.chosen.insert(id);
        self.active = Some(id);
        self.anchor = Some(id);
    }

    pub fn clear(&mut self) {
        self.chosen.clear();
        self.active = None;
        self.anchor = None;
    }

    /// Drops rows that are no longer loaded.
    pub fn keep(&mut self, loaded: impl Fn(i64) -> bool) {
        self.chosen.retain(|id| loaded(*id));
        self.active = self.active.filter(|id| loaded(*id));
        self.anchor = self.anchor.filter(|id| loaded(*id));
    }

    fn toggle(&mut self, id: i64) {
        if !self.chosen.remove(&id) {
            self.chosen.insert(id);
        }
        self.active = Some(id);
        self.anchor = Some(id);
    }

    /// Chooses the rows from the anchor to `to` (places in `ids`), the keys on `to`.
    fn extend(&mut self, ids: &[i64], to: usize) {
        let Some(&id) = ids.get(to) else { return };
        let from = self
            .anchor
            .and_then(|a| ids.iter().position(|&i| i == a))
            .unwrap_or(to);
        self.chosen = ids[from.min(to)..=from.max(to)].iter().copied().collect();
        self.active = Some(id);
    }

    fn all(&mut self, ids: &[i64]) {
        self.chosen = ids.iter().copied().collect();
    }
}

/// A loaded row and the number of its reading, which the rows' memos key on.
pub struct GridRow {
    pub data: TrafficQueryRow,
    pub rev: u64,
}

pub type Rows = Vec<Rc<GridRow>>;

/// `formatBytes`.
pub fn format_bytes(n: Option<u64>) -> String {
    match n {
        None => String::new(),
        Some(n) if n < 1024 => n.to_string(),
        Some(n) if n < 1024 * 1024 => format!("{:.1}K", n as f64 / 1024.0),
        Some(n) => format!("{:.1}M", n as f64 / (1024.0 * 1024.0)),
    }
}

/// `formatDuration`.
pub fn format_duration(ms: Option<u64>) -> String {
    match ms {
        None => String::new(),
        Some(ms) if ms < 1000 => format!("{ms} ms"),
        Some(ms) => format!("{:.2} s", ms as f64 / 1000.0),
    }
}

/// Time of day, UTC.
fn time_text(ms: i64) -> String {
    if ms <= 0 {
        return String::new();
    }
    let secs = ms.div_euclid(1000).rem_euclid(86_400);
    format!(
        "{:02}:{:02}:{:02}",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

fn title_case(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// `exchangeStatus`: the code, or the exchange's state while it has none worth showing; true
/// for a state (drawn muted).
fn status_text(row: &TrafficQueryRow) -> (String, bool) {
    let r = &row.record;
    match r.state {
        TrafficState::Pending => ("pending".to_string(), true),
        TrafficState::Failed | TrafficState::Interrupted => (r.state.as_db_str().to_string(), true),
        TrafficState::Dropped if r.status_code > 0 => (format!("{} dropped", r.status_code), true),
        TrafficState::Dropped => ("dropped".to_string(), true),
        TrafficState::Complete if r.status_code > 0 => (r.status_code.to_string(), false),
        TrafficState::Complete => ("—".to_string(), false),
    }
}

/// `exchangeDuration`: time so far while pending, else the recorded duration.
fn duration_text(row: &TrafficQueryRow) -> String {
    if row.record.state == TrafficState::Pending && row.record.timestamp_ms > 0 {
        let now = super::now_ms();
        return format_duration(Some((now - row.record.timestamp_ms).max(0) as u64));
    }
    format_duration(row.duration_ms)
}

/// What a cell shows, owned so its memo can build it.
enum Content {
    Plain(String, Color),
    Strong(String, Color),
    /// A highlight's colour, in a square of the tag radius.
    Swatch(Color, f32),
    Note(String, String),
    Empty,
}

fn content(t: &Theme, row: &TrafficQueryRow, col: usize) -> Content {
    let r = &row.record;
    let body = t.colors.text_body;
    let muted = t.colors.text_muted;
    let plain = |s: String| Content::Plain(s, body);
    match COLS.get(col).map(|c| c.id).unwrap_or_default() {
        "id" => Content::Plain(format!("#{}", r.id), muted),
        "tool" => plain(title_case(tool_name(r.tool))),
        "host" => plain(r.host.clone()),
        "method" => Content::Strong(r.method.clone(), theme::method_color(t, &r.method)),
        "url" => plain(record_url(r)),
        "params" => plain(if row.has_params { "yes" } else { "" }.to_string()),
        "status" => match status_text(row) {
            (s, true) if r.state == TrafficState::Pending => Content::Plain(s, muted),
            (s, true) => Content::Plain(s, muted),
            (s, false) => Content::Strong(
                s,
                theme::status_color(t, (r.status_code > 0).then_some(r.status_code)),
            ),
        },
        "length" => plain(format_bytes(row.response_length)),
        "mime" => plain(
            row.mime_type
                .map_or_else(String::new, |m| m.as_db_str().to_string()),
        ),
        "extension" => plain(row.extension.clone()),
        "title" => plain(row.page_title.clone()),
        "tls" => plain(
            if r.scheme == TrafficScheme::Https {
                "yes"
            } else {
                ""
            }
            .to_string(),
        ),
        "version" => plain(r.http_version.clone()),
        "time" => plain(time_text(r.timestamp_ms)),
        "duration" => plain(duration_text(row)),
        "color" => theme::highlight_color(t, &row.color).map_or(Content::Empty, |c| {
            Content::Swatch(c, Tokens::of(t).radius.tag)
        }),
        "note" => Content::Note(
            row.tags
                .iter()
                .map(|tag| format!("#{tag}"))
                .collect::<Vec<_>>()
                .join(" "),
            row.note.clone(),
        ),
        _ => Content::Empty,
    }
}

/// What a cell shows, as an element (none for a blank cell).
fn cell_inner(label_key: String, what: Content, ink: &Ink) -> Option<El<App>> {
    // A text takes the cell's width so a long one ends in an ellipsis, its words in a tooltip.
    let fill = |e: El<App>| e.w(0.0).grow(1.0);
    let words = |e: El<App>| {
        e.family(Family::Mono)
            .font_size(ink.size)
            .line_height(ink.line_h)
            .max_lines(1)
    };
    match what {
        Content::Plain(s, c) => Some(grid::data(ink, s.clone(), c).key(label_key).tooltip(s)),
        Content::Strong(s, c) => Some(
            grid::data(ink, s.clone(), c)
                .key(label_key)
                .weight(ink.semibold)
                .tooltip(s),
        ),
        Content::Swatch(c, radius) => Some(
            el().key(label_key)
                .size(ink.size, ink.size)
                .radius(radius)
                .fill(c),
        ),
        Content::Note(tags, note) => {
            let tip = match (tags.is_empty(), note.is_empty()) {
                (false, false) => format!("{tags} {note}"),
                (false, true) => tags.clone(),
                _ => note.clone(),
            };
            let mut spans = Vec::new();
            if !tags.is_empty() {
                spans.push(span(tags).color(ink.muted));
                if !note.is_empty() {
                    spans.push(span(format!(" {note}")));
                }
            } else {
                spans.push(span(note));
            }
            Some(fill(words(rich(spans)).key(label_key).tooltip(tip)))
        }
        Content::Empty => None,
    }
}

/// One body row: its cells at their widths, the highlight tint, the choice, the line under
/// it and what a press, a double press and a secondary press do.
fn build_row(
    id: i64,
    cells: Vec<(f32, Option<El<App>>)>,
    tint: Option<Color>,
    chosen: bool,
    min_w: f32,
    ink: &Ink,
) -> El<App> {
    let cells = cells
        .into_iter()
        .enumerate()
        .map(|(d, (width, inner))| grid::cell(ink, d, width, inner));
    grid::row_of(ink, chosen, tint, min_w, cells)
        .on_press_with(move |s: &mut App, a| click(s, a, id))
        .on_double_click_with(move |s: &mut App, a| actions::send_to_repeater(s, a, Some(id)))
        .on_context_menu_with(move |s: &mut App, a, ev: ContextEvent| {
            actions::open_menu(s, a, id, ev)
        })
}

fn note_editor(cx: &Cx, edit: &NoteEdit) -> El<App> {
    let (label, placeholder) = if edit.tags {
        (
            format!("Tags for exchange #{}", edit.id),
            "Tags, comma-separated: Enter saves, Esc cancels",
        )
    } else {
        (
            format!("Note for exchange #{}", edit.id),
            "Note: Enter saves, Esc cancels",
        )
    };
    row()
        .w_full()
        .align(Align::Center)
        .on_key_with(|s: &mut App, a, ev| {
            if ev.key == "Escape" {
                actions::close_note(s, a, false);
                return true;
            }
            false
        })
        .child(
            ui::field(cx, "history-note-input", &label, edit.text.clone())
                .placeholder(placeholder)
                .on_change(|s: &mut App, _, v| {
                    if let Some(e) = s.history.note_edit.as_mut() {
                        e.text = v;
                    }
                })
                .on_submit(|s: &mut App, a| actions::close_note(s, a, true))
                .build(cx)
                .w_full(),
        )
}

/// The columns the grid draws this frame: places in [`COLS`] with their widths.
pub struct Fit {
    cols: Rc<[(usize, f32)]>,
    min_w: f32,
    /// Moves when the columns or their widths do; the memos key on it.
    stamp: u64,
}

/// The shown columns fitted to `room` px: with the default set the least needed leave until
/// the rest fit with the URL at [`URL_MIN`] or wider (`keep` never leaves: the note being
/// written). The URL, else the last column, takes the room left over.
pub fn fit(shown: &Shown, room: f32, keep: Option<usize>) -> Fit {
    let mut cols: Vec<usize> = (0..COLS.len()).filter(|&i| shown[i]).collect();
    let chosen = *shown != COLS.each_ref().map(|c| c.default_on);
    let flex = |cols: &[usize]| {
        cols.iter()
            .position(|&i| i == URL)
            .or(cols.len().checked_sub(1))
    };
    let least = |cols: &[usize]| -> f32 {
        let f = flex(cols);
        cols.iter()
            .enumerate()
            .map(|(at, &i)| {
                if Some(at) == f && i == URL {
                    URL_MIN
                } else {
                    COLS[i].width
                }
            })
            .sum()
    };
    while !chosen && cols.len() > 1 && least(&cols) > room {
        let Some(at) = (0..cols.len())
            .filter(|&at| Some(cols[at]) != keep)
            .min_by_key(|&at| COLS[cols[at]].keep)
        else {
            break;
        };
        cols.remove(at);
    }
    let mut widths: Vec<(usize, f32)> = cols.iter().map(|&i| (i, COLS[i].width)).collect();
    let total: f32 = widths.iter().map(|(_, w)| w).sum();
    if let Some(at) = flex(&cols) {
        let (i, w) = &mut widths[at];
        let floor = if *i == URL { URL_MIN } else { *w };
        *w = (*w + room - total).max(floor);
    }
    let min_w = widths.iter().map(|(_, w)| w).sum();
    let mut h = DefaultHasher::new();
    for (i, w) in &widths {
        i.hash(&mut h);
        w.to_bits().hash(&mut h);
    }
    Fit {
        cols: Rc::from(widths),
        min_w,
        stamp: h.finish(),
    }
}

/// A memo's version from what its build reads.
fn version(parts: &[u64]) -> u64 {
    let mut h = DefaultHasher::new();
    parts.hash(&mut h);
    h.finish()
}

/// Body row `pos`: kept as it was unless its row, its choice, the columns or the appearance
/// changed. The row whose note is being written is built each time, with its field.
fn body_row(app: &App, cx: &Cx, fit: &Fit, pos: usize) -> El<App> {
    let h = &app.history;
    let Some(gr) = h.rows.get(pos) else {
        return el();
    };
    let t = cx.theme();
    let id = gr.data.record.id;
    let chosen = h.grid.contains(id);
    let ink = Ink::of(t);
    let tint = theme::highlight_color(t, &gr.data.color).map(|c| theme::highlight_tint(c, chosen));
    let min_w = fit.min_w;
    if let Some(edit) = h.note_edit.as_ref().filter(|e| e.id == id) {
        let cells = fit
            .cols
            .iter()
            .map(|&(c, w)| {
                let inner = if c == NOTE {
                    Some(note_editor(cx, edit))
                } else {
                    cell_inner(
                        format!("history-r{id}-{}", COLS[c].id),
                        content(t, &gr.data, c),
                        &ink,
                    )
                };
                (w, inner)
            })
            .collect();
        return build_row(id, cells, tint, chosen, min_w, &ink);
    }
    let dark = t.scheme == weft::Scheme::Dark;
    let version = version(&[gr.rev, fit.stamp, u64::from(chosen), u64::from(dark)]);
    let gr = Rc::clone(gr);
    let cols = Rc::clone(&fit.cols);
    let theme = t.clone();
    memo(format!("{KEY}:r{id}"), version, move || {
        let cells = cols
            .iter()
            .map(|&(c, w)| {
                (
                    w,
                    cell_inner(
                        format!("history-r{id}-{}", COLS[c].id),
                        content(&theme, &gr.data, c),
                        &ink,
                    ),
                )
            })
            .collect();
        build_row(id, cells, tint, chosen, min_w, &ink)
    })
}

/// The header: a title per shown column, pressed to sort (React's `nextSort`).
fn header(app: &App, cx: &Cx, fit: &Fit) -> El<App> {
    let h = &app.history;
    let t = cx.theme();
    let cols = fit.cols.clone();
    let min_w = fit.min_w;
    let sorted = COLS.iter().position(|k| k.sort == h.sort.column);
    let descending = h.sort.descending;
    let dark = t.scheme == weft::Scheme::Dark;
    let version = version(&[
        sorted.unwrap_or(COLS.len()) as u64,
        u64::from(descending),
        fit.stamp,
        u64::from(dark),
    ]);
    let ink = Ink::of(t);
    // Sticky over the rows it scrolls past: the island's own surface.
    let (fill, strong) = (ui::color::island(t), t.colors.text_strong);
    memo(format!("{KEY}:head"), version, move || {
        let mut head = row()
            .role(Role::Row)
            .w_full()
            .min_w(min_w)
            .h(ink.row_h)
            .fill(fill)
            .align(Align::Center);
        for (d, &(ci, w)) in cols.iter().enumerate() {
            let k = &COLS[ci];
            let on = sorted == Some(ci);
            let mut cell = grid::header_cell(&ink, d, w, k.title, false)
                .key(format!("{KEY}:h:{}", k.id))
                .label(k.title)
                .gap(ui::space::XS)
                .hover_fill(ink.hover)
                .cursor(Cursor::Pointer)
                .on_press_with(move |s: &mut App, _| sort_by(s, ci));
            if on {
                let order = if descending {
                    SortOrder::Descending
                } else {
                    SortOrder::Ascending
                };
                cell = cell.sort_order(order).child(
                    icon(if descending {
                        Builtin::ArrowDown
                    } else {
                        Builtin::ArrowUp
                    })
                    .size(ink.size)
                    .color(strong)
                    .el()
                    .shrink(0.0),
                );
            }
            head = head.child(cell);
        }
        head.child(
            el().absolute()
                .left(0.0)
                .right(0.0)
                .bottom(0.0)
                .h(1.0)
                .fill(ink.line),
        )
    })
}

fn sort_by(app: &mut App, col: usize) {
    let Some((col, descending)) = next_sort(&app.history, col) else {
        return;
    };
    app.history.sort.column = COLS[col].sort;
    app.history.sort.descending = descending;
    super::reload(app);
}

/// A press on row `id`: with Shift the range from the anchor, with the shortcut key one more
/// or one less, else only it.
fn click(app: &mut App, act: &mut Act, id: i64) {
    act.focus(KEY);
    let m = act.mods();
    let h = &mut app.history;
    if m.shift {
        let ids: Vec<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
        if let Some(to) = ids.iter().position(|&i| i == id) {
            h.grid.extend(&ids, to);
        }
    } else if m.cmd || m.ctrl {
        h.grid.toggle(id);
    } else if h.grid.current() == Some(id) && h.grid.chosen.len() == 1 {
        act.view_unchanged();
        return;
    } else {
        h.grid.select_only(id);
    }
    actions::on_selection(app, act, true);
}

/// The keys of the grid: the arrows, Page Up and Down, Home and End move the choice (Shift
/// grows it from the anchor), Space and the shortcut key with Space choose, the shortcut key
/// with A chooses all, Enter sends the row to Repeater. A key that changes nothing says so,
/// so the view does not run for it.
fn on_key(app: &mut App, act: &mut Act, ev: &KeyEvent, page: usize) -> bool {
    let m = ev.mods;
    let h = &mut app.history;
    let n = h.rows.len();
    if n == 0 || m.alt {
        act.view_unchanged();
        return false;
    }
    let last = n - 1;
    let at = h
        .grid
        .active
        .and_then(|a| h.rows.iter().position(|r| r.data.record.id == a));
    let target = match ev.key.as_str() {
        "ArrowDown" if m.cmd => Some(last),
        "ArrowUp" if m.cmd => Some(0),
        "ArrowDown" => Some(at.map_or(0, |p| (p + 1).min(last))),
        "ArrowUp" => Some(at.map_or(0, |p| p.saturating_sub(1))),
        "PageDown" => Some(at.map_or(0, |p| (p + page).min(last))),
        "PageUp" => Some(at.map_or(0, |p| p.saturating_sub(page))),
        "Home" => Some(0),
        "End" => Some(last),
        _ => None,
    };
    if let Some(to) = target {
        let id = h.rows[to].data.record.id;
        if !m.shift && h.grid.current() == Some(id) && h.grid.chosen.len() == 1 {
            act.view_unchanged();
            return true;
        }
        if m.shift {
            let ids: Vec<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
            h.grid.extend(&ids, to);
        } else {
            h.grid.select_only(id);
        }
        // The header is the list's first row.
        act.scroll_to_row(KEY, to + 1, Align::Stretch);
        actions::on_selection(app, act, false);
        return true;
    }
    match ev.key.as_str() {
        "Space" | " " => {
            let Some(id) = at.map(|p| h.rows[p].data.record.id) else {
                act.view_unchanged();
                return false;
            };
            if m.cmd {
                h.grid.toggle(id);
            } else {
                h.grid.select_only(id);
            }
            actions::on_selection(app, act, true);
            true
        }
        "a" | "A" if m.cmd && !m.shift => {
            let ids: Vec<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
            h.grid.all(&ids);
            actions::on_selection(app, act, true);
            true
        }
        "Enter" if !m.shift && !m.cmd => {
            let id = h.grid.current();
            if id.is_none() {
                act.view_unchanged();
                return false;
            }
            actions::send_to_repeater(app, act, id);
            true
        }
        _ => {
            act.view_unchanged();
            false
        }
    }
}

/// React's `nextSort`: the active column flips; another starts ascending, id and time
/// newest first.
fn next_sort(h: &State, col: usize) -> Option<(usize, bool)> {
    let k = COLS.get(col)?;
    let descending = if h.sort.column == k.sort {
        !h.sort.descending
    } else {
        matches!(k.sort, TrafficSortColumn::Id | TrafficSortColumn::Time)
    };
    Some((col, descending))
}

fn menu_items(app: &App) -> Vec<MenuOption<App>> {
    let h = &app.history;
    let target = actions::menu_target(app).and_then(|id| h.row(id));
    let current = target.map(|r| r.color.as_str()).unwrap_or_default();
    let has_note = target.is_some_and(|r| !r.note.is_empty());
    let has_tags = target.is_some_and(|r| !r.tags.is_empty());
    let bookmarked = target.is_some_and(|r| r.bookmarked);
    let mut highlight: Vec<MenuOption<App>> = theme::HIGHLIGHTS
        .into_iter()
        .map(|name| {
            MenuOption::new(title_case(name))
                .disabled(current == name)
                .on_press(move |s: &mut App, _| actions::annotate_color(s, name))
        })
        .collect();
    highlight.push(MenuOption::separator());
    highlight.push(
        MenuOption::new("Clear highlight")
            .disabled(current.is_empty())
            .on_press(|s: &mut App, _| actions::annotate_color(s, "")),
    );
    let mut items = vec![
        MenuOption::new("Highlight").submenu(highlight),
        MenuOption::separator(),
        MenuOption::new(if has_note {
            "Edit note…"
        } else {
            "Add note…"
        })
        .on_press(|s: &mut App, a| actions::begin_note(s, a, false)),
        MenuOption::new(if has_tags {
            "Edit tags…"
        } else {
            "Add tags…"
        })
        .on_press(|s: &mut App, a| actions::begin_note(s, a, true)),
    ];
    if has_note {
        items.push(MenuOption::new("Clear note").on_press(|s: &mut App, _| actions::clear_note(s)));
    }
    items.extend([
        MenuOption::new(if bookmarked {
            "Remove bookmark"
        } else {
            "Bookmark"
        })
        .on_press(move |s: &mut App, _| actions::bookmark(s, !bookmarked)),
        MenuOption::separator(),
        MenuOption::new("Send to Repeater")
            .icon(Builtin::Send)
            .on_press(|s: &mut App, a| actions::send_to_repeater(s, a, None)),
        MenuOption::separator(),
        MenuOption::new("Add host to scope")
            .on_press(|s: &mut App, _| actions::change_scope(s, true)),
        MenuOption::new("Remove host from scope")
            .on_press(|s: &mut App, _| actions::change_scope(s, false)),
        MenuOption::separator(),
        MenuOption::new("Copy URL").on_press(|s: &mut App, a| actions::copy_url(s, a)),
        MenuOption::new("Copy cURL").on_press(|s: &mut App, a| actions::copy_curl(s, a)),
    ]);
    items
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let h = &app.history;
    let t = cx.theme();
    let ids: Rc<[i64]> = h.rows.iter().map(|r| r.data.record.id).collect();
    let count = ids.len();
    let keep = h.note_edit.as_ref().map(|_| NOTE);
    let fit = Rc::new(fit(&h.shown, app.pane_width(cx, Pane::History), keep));
    let ncols = fit.cols.len();
    let row_h = Ink::of(t).row_h;
    // A page is the rows the grid shows: 44% of the window, less the header.
    let page = ((cx.size().1 * 0.44 / row_h) as usize)
        .saturating_sub(1)
        .max(1);
    let mut grid = list(
        KEY,
        count + 1,
        move |i| match i.checked_sub(1).and_then(|p| ids.get(p)) {
            Some(id) => format!("{KEY}:r{id}"),
            None => format!("{KEY}:head"),
        },
        move |s: &App, cx: &Cx, i| match i.checked_sub(1) {
            Some(pos) => body_row(s, cx, &fit, pos),
            None => header(s, cx, &fit),
        },
    )
    .role(Role::Grid)
    .label("HTTP traffic exchanges")
    .a11y_grid(count + 1, ncols)
    .multiselectable()
    .estimate(move |_| row_h)
    .sticky_header_rows(1, |_| 0)
    .w_full()
    .h_full()
    .scroll()
    .focusable()
    .focus_ring(t.colors.focus_ring)
    .on_key_with(move |s: &mut App, a: &mut Act, ev: &KeyEvent| on_key(s, a, ev, page))
    .on_scroll_with(|s: &mut App, a: &mut Act, st: ScrollState| {
        // Scrolling moves what is drawn, not what the view reads, unless a page is read.
        let near_end = st.content.h - (st.offset.y + st.viewport.h) < NEAR_END;
        if !(near_end && super::load_more(s)) {
            a.view_unchanged();
        }
    });
    if let Some(id) = h.grid.active.filter(|id| h.grid.contains(*id)) {
        grid = grid.active_descendant(format!("{KEY}:r{id}"));
    }
    ContextMenu::new("history-menu", grid)
        .items(menu_items(app))
        .bind(&app.history.menu, |s: &mut App| &mut s.history.menu)
        .build(cx)
}

/// The grid, or what stands in its place when there are no rows.
pub fn region(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let h = &app.history;
    if h.rows.is_empty() && h.loaded {
        let nothing = h.total == 0 && h.filter.describe().is_empty();
        let e = col()
            .key("history-empty-wrap")
            .w_full()
            .h_full()
            .pad(Tokens::of(t).inset)
            .center()
            .gap(ui::space::SM);
        return if nothing {
            e.child(ui::text::title(t, "No HTTP traffic captured yet").key("history-empty"))
                .child(
                    ui::text::body(
                        t,
                        "Open a testing browser from Intercept, or send a request from Repeater.",
                    )
                    .color(t.colors.text_muted)
                    .text_align(weft::TextAlign::Center),
                )
        } else {
            e.child(
                ui::text::body(t, "No exchanges match this filter.")
                    .key("history-empty")
                    .color(t.colors.text_muted),
            )
        };
    }
    view(app, cx)
}

/// Show the columns in `ids`, in catalog order.
pub fn apply_columns(shown: &mut Shown, ids: &[String]) {
    for (on, k) in shown.iter_mut().zip(&COLS) {
        *on = ids.iter().any(|id| id == k.id);
    }
}

/// The ids of the columns shown, in catalog order.
pub fn shown_columns(shown: &Shown) -> Vec<String> {
    COLS.iter()
        .zip(shown)
        .filter(|(_, on)| **on)
        .map(|(k, _)| k.id.to_string())
        .collect()
}

pub fn default_columns() -> Vec<String> {
    COLS.iter()
        .filter(|k| k.default_on)
        .map(|k| k.id.to_string())
        .collect()
}
