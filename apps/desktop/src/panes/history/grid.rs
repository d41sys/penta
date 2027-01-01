//! The traffic grid: React's `TrafficGrid` columns in their order and formats, highlighted
//! rows tinted whole, many rows chosen at once, the keys, the row menu and the note editor.
//!
//! The grid is a virtual `list` of whole rows, each behind a `memo` whose version moves only
//! when its row was read again, its choice changed, the columns changed or the appearance
//! did. A frame that moves the selection builds the two rows that changed; the others are
//! kept as they were, layout and shaped text included.
//!
//! The columns fit the pane: the least needed of the default set leave first as the pane
//! narrows (never a half-cut column) and the URL takes what room is left. A column the person
//! turned on stays; the grid scrolls sideways when those alone are wider than the pane.

use std::collections::BTreeSet;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::rc::Rc;

use domain::store::{Found, TrafficQueryRow, TrafficSortColumn};
use domain::{TrafficScheme, TrafficState};
use weft::kit::ContextMenu;
use weft::{
    Act, Align, Builtin, Color, ContextEvent, Cursor, Cx, El, Family, KeyEvent, Role, ScrollState,
    SortOrder, Strings, TextAlign, Theme, col, el, icon, list, memo, rich, row, span,
};

use super::filter::tool_name;
use super::{Log, NoteEdit, State, actions, own};
use crate::App;
use crate::host::record_url;
use crate::panes::message;
use crate::shell;
use ui::theme;
use ui::{self, Tokens, grid, grid::Ink};

/// Load the next page when the grid is this close to its end, px.
const NEAR_END: f32 = 600.0;

/// A column of React's catalog (`HISTORY_COLUMNS`), its width, its store sort, whether it
/// shows by default (`DEFAULT_HISTORY_COLUMNS`) and how long it stays as the pane narrows (the
/// lowest leaves first).
pub struct Col {
    pub id: &'static str,
    /// The message key of its title.
    pub title_key: &'static str,
    width: f32,
    pub sort: TrafficSortColumn,
    pub default_on: bool,
    keep: u8,
}

const fn c(
    id: &'static str,
    title_key: &'static str,
    width: f32,
    sort: TrafficSortColumn,
    default_on: bool,
    keep: u8,
) -> Col {
    Col {
        id,
        title_key,
        width,
        sort,
        default_on,
        keep,
    }
}

pub const COLS: [Col; 23] = [
    c(
        "id",
        "history.col.id",
        72.0,
        TrafficSortColumn::Id,
        true,
        12,
    ),
    c(
        "tool",
        "history.col.tool",
        90.0,
        TrafficSortColumn::Tool,
        true,
        7,
    ),
    c(
        "account",
        "history.col.account",
        112.0,
        TrafficSortColumn::Account,
        true,
        6,
    ),
    c(
        "device",
        "history.col.device",
        112.0,
        TrafficSortColumn::Device,
        true,
        6,
    ),
    c("host", "ui.host", 168.0, TrafficSortColumn::Host, true, 8),
    c(
        "method",
        "ui.method",
        80.0,
        TrafficSortColumn::Method,
        true,
        10,
    ),
    c(
        "url",
        "history.col.url",
        320.0,
        TrafficSortColumn::Url,
        true,
        11,
    ),
    c(
        "params",
        "history.col.params",
        64.0,
        TrafficSortColumn::Params,
        false,
        1,
    ),
    c(
        "status",
        "ui.status",
        108.0,
        TrafficSortColumn::Status,
        true,
        9,
    ),
    c(
        "length",
        "history.col.length",
        80.0,
        TrafficSortColumn::Length,
        true,
        6,
    ),
    c(
        "mime",
        "history.col.mime",
        80.0,
        TrafficSortColumn::Mime,
        true,
        4,
    ),
    c(
        "extension",
        "history.col.extension",
        60.0,
        TrafficSortColumn::Extension,
        false,
        1,
    ),
    c(
        "title",
        "history.col.title",
        140.0,
        TrafficSortColumn::Title,
        true,
        1,
    ),
    c(
        "tls",
        "history.col.tls",
        52.0,
        TrafficSortColumn::Tls,
        false,
        1,
    ),
    c(
        "version",
        "history.col.version",
        96.0,
        TrafficSortColumn::Version,
        true,
        2,
    ),
    c("time", "ui.time", 96.0, TrafficSortColumn::Time, false, 2),
    c(
        "duration",
        "history.col.duration",
        90.0,
        TrafficSortColumn::Duration,
        true,
        5,
    ),
    c(
        "color",
        "history.col.color",
        64.0,
        TrafficSortColumn::Color,
        false,
        3,
    ),
    c("note", "ui.note", 160.0, TrafficSortColumn::Note, true, 3),
    c(
        "edited",
        "history.col.edited",
        64.0,
        TrafficSortColumn::Edited,
        false,
        1,
    ),
    c(
        "ip",
        "history.col.ip",
        120.0,
        TrafficSortColumn::RemoteIp,
        false,
        1,
    ),
    c(
        "cookies",
        "history.col.cookies",
        140.0,
        TrafficSortColumn::Cookies,
        false,
        1,
    ),
    c(
        "listener",
        "history.col.listener",
        96.0,
        TrafficSortColumn::ListenerPort,
        false,
        1,
    ),
];

/// The names of the cookies a response sets, comma-separated (the Cookies column).
pub fn set_cookie_names(response_headers_json: &str) -> String {
    domain::HeaderList::from_json(response_headers_json)
        .unwrap_or_default()
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, value)| {
            let name = value.split(['=', ';']).next()?.trim();
            (!name.is_empty()).then_some(name)
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The width of a column of the person's own.
const OWN_W: f32 = 160.0;

/// Columns past the catalog's are the person's own, in their order.
fn width_of(col: usize) -> f32 {
    COLS.get(col).map_or(OWN_W, |c| c.width)
}

/// The key a column's cells go by.
fn id_of(col: usize) -> std::borrow::Cow<'static, str> {
    match COLS.get(col) {
        Some(c) => c.id.into(),
        None => format!("own{}", col - COLS.len()).into(),
    }
}

pub const NOTE: usize = 18;
const URL: usize = 6;
/// The column of the account whose browser sent the exchange; only drawn once one has.
pub const ACCOUNT: usize = 2;
/// The paired device's column: like the account's, left out while there is nothing in it.
const DEVICE: usize = 3;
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
    /// What each own column's rule found, once read.
    pub own: Option<Rc<[Found]>>,
}

pub type Rows = Vec<Rc<GridRow>>;

/// `formatBytes`.
pub fn format_bytes(n: Option<u64>) -> String {
    match n {
        None => String::new(),
        Some(n) if n < 1024 => format!("{n} B"),
        Some(n) if n < 1024 * 1024 => format!("{:.1} KB", n as f64 / 1024.0),
        Some(n) => format!("{:.1} MB", n as f64 / (1024.0 * 1024.0)),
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

/// The words the cells say, in the window's language: read once a view, so that a memo can
/// keep them.
struct CellWords {
    strings: Strings,
}

/// A cell of any column: the catalog's, or the person's own.
fn cell_content(t: &Theme, row: &GridRow, col: usize, words: &CellWords) -> Content {
    match col.checked_sub(COLS.len()) {
        Some(i) => match row.own.as_ref().and_then(|cells| cells.get(i)) {
            Some(found) => {
                Content::Plain(own::cell_text(&words.strings, found), t.colors.text_body)
            }
            None => Content::Empty,
        },
        None => content(t, &row.data, col, words),
    }
}

/// `exchangeStatus`: the code, or the exchange's state while it has none worth showing; true
/// for a state (drawn muted).
fn status_text(row: &TrafficQueryRow, words: &CellWords) -> (String, bool) {
    let r = &row.record;
    let said = |key: &str| (words.strings.get(key).to_string(), true);
    match r.state {
        TrafficState::Pending => said("history.state.pending"),
        TrafficState::Failed => said("history.state.failed"),
        TrafficState::Interrupted => said("history.state.interrupted"),
        TrafficState::Dropped if r.status_code > 0 => (
            words
                .strings
                .format("history.state.code_dropped", &[("code", &r.status_code)]),
            true,
        ),
        TrafficState::Dropped => said("history.state.dropped"),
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
    /// A number that compares down its column: right-aligned.
    Figure(String, Color),
    /// A highlight's colour, in a square of the tag radius.
    Swatch(Color, f32),
    Note(String, String),
    Empty,
}

fn content(t: &Theme, row: &TrafficQueryRow, col: usize, words: &CellWords) -> Content {
    let r = &row.record;
    let body = t.colors.text_body;
    let muted = t.colors.text_muted;
    let plain = |s: String| Content::Plain(s, body);
    let flag = |on: bool| {
        plain(if on {
            words.strings.get("history.cell.yes").to_string()
        } else {
            String::new()
        })
    };
    match COLS.get(col).map(|c| c.id).unwrap_or_default() {
        "id" => Content::Figure(format!("#{}", r.id), muted),
        "tool" => plain(ui::text::capitalize(tool_name(r.tool))),
        "account" => plain(row.account.clone()),
        "device" => plain(row.device.clone()),
        "host" => plain(r.host.clone()),
        "method" => Content::Strong(r.method.clone(), theme::method_color(t, &r.method)),
        "url" => plain(record_url(r)),
        "params" => flag(row.has_params),
        "status" => match status_text(row, words) {
            (s, true) => Content::Plain(s, muted),
            (s, false) => Content::Strong(
                s,
                theme::status_color(t, (r.status_code > 0).then_some(r.status_code)),
            ),
        },
        "length" => Content::Figure(format_bytes(row.response_length), body),
        "mime" => plain(
            row.mime_type
                .map_or_else(String::new, |m| m.as_db_str().to_string()),
        ),
        "extension" => plain(row.extension.clone()),
        "title" => plain(row.page_title.clone()),
        "tls" => flag(r.scheme == TrafficScheme::Https),
        "version" => plain(r.http_version.clone()),
        "edited" => flag(row.edited),
        "ip" => plain(row.remote_ip.clone()),
        "cookies" => plain(set_cookie_names(&r.response_headers_json)),
        "listener" => plain(
            row.listener_port
                .map_or_else(String::new, |p| p.to_string()),
        ),
        "time" => plain(ui::clock_or(r.timestamp_ms, "")),
        "duration" => Content::Figure(duration_text(row), body),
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
        Content::Figure(s, c) => Some(
            grid::data(ink, s.clone(), c)
                .key(label_key)
                .text_align(TextAlign::End)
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
    log: Log,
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
        .on_press_with(move |s: &mut App, a| click(s, a, log, id))
        .on_double_click_with(move |s: &mut App, a| actions::send_to_repeater(s, a, log, Some(id)))
        .on_context_menu_with(move |s: &mut App, a, ev: ContextEvent| {
            actions::open_menu(s, a, log, id, ev)
        })
}

fn note_editor(cx: &Cx, log: Log, edit: &NoteEdit) -> El<App> {
    let (label_key, placeholder_key) = if edit.tags {
        ("history.note_edit.tags_name", "history.note_edit.tags_hint")
    } else {
        ("history.note_edit.note_name", "history.note_edit.note_hint")
    };
    let label = cx.format(label_key, &[("id", &edit.id)]);
    let placeholder = cx.text(placeholder_key);
    row()
        .w_full()
        .align(Align::Center)
        .on_key_with(move |s: &mut App, a, ev| {
            if ev.key == "Escape" {
                actions::close_note(s, a, log, false);
                return true;
            }
            false
        })
        .child(
            ui::field(cx, &log.key("note-input"), &label, edit.text.clone())
                .placeholder(placeholder)
                .on_change(move |s: &mut App, _, v| {
                    if let Some(e) = log.of_mut(s).note_edit.as_mut() {
                        e.text = v;
                    }
                })
                .on_submit(move |s: &mut App, a| actions::close_note(s, a, log, true))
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

/// The shown columns fitted to `room` px: the least needed of the default set leave until the
/// rest fit with the URL at [`URL_MIN`] or wider (`keep` and the columns turned on in Table
/// settings never leave). The URL, else the last column, takes the room left over.
pub fn fit(shown: &Shown, own: usize, room: f32, keep: Option<usize>) -> Fit {
    let mut cols: Vec<usize> = (0..COLS.len())
        .filter(|&i| shown[i])
        .chain(COLS.len()..COLS.len() + own)
        .collect();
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
                    width_of(i)
                }
            })
            .sum()
    };
    while cols.len() > 1 && least(&cols) > room {
        let Some(at) = (0..cols.len())
            .filter(|&at| {
                Some(cols[at]) != keep && COLS.get(cols[at]).is_some_and(|c| c.default_on)
            })
            .min_by_key(|&at| COLS.get(cols[at]).map_or(u8::MAX, |c| c.keep))
        else {
            break;
        };
        cols.remove(at);
    }
    let mut widths: Vec<(usize, f32)> = cols.iter().map(|&i| (i, width_of(i))).collect();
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

/// A memo's version from what its build reads, the language of its words included.
fn version(parts: &[u64], language: &str) -> u64 {
    let mut h = DefaultHasher::new();
    parts.hash(&mut h);
    language.hash(&mut h);
    h.finish()
}

/// Body row `pos`: kept as it was unless its row, its choice, the columns or the appearance
/// changed. The row whose note is being written is built each time, with its field.
fn body_row(app: &App, cx: &Cx, log: Log, fit: &Fit, words: &Rc<CellWords>, pos: usize) -> El<App> {
    let h = log.of(app);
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
                    Some(note_editor(cx, log, edit))
                } else {
                    cell_inner(
                        log.key(&format!("r{id}-{}", id_of(c))),
                        cell_content(t, gr, c, words),
                        &ink,
                    )
                };
                (w, inner)
            })
            .collect();
        return build_row(log, id, cells, tint, chosen, min_w, &ink);
    }
    let dark = t.scheme == weft::Scheme::Dark;
    let version = version(
        &[gr.rev, fit.stamp, u64::from(chosen), u64::from(dark)],
        cx.language(),
    );
    let gr = Rc::clone(gr);
    let words = Rc::clone(words);
    let cols = Rc::clone(&fit.cols);
    let theme = t.clone();
    memo(format!("{}:r{id}", log.key("grid")), version, move || {
        let cells = cols
            .iter()
            .map(|&(c, w)| {
                (
                    w,
                    cell_inner(
                        log.key(&format!("r{id}-{}", id_of(c))),
                        cell_content(&theme, &gr, c, &words),
                        &ink,
                    ),
                )
            })
            .collect();
        build_row(log, id, cells, tint, chosen, min_w, &ink)
    })
}

/// The header: a title per shown column, pressed to sort (React's `nextSort`).
fn header(app: &App, cx: &Cx, log: Log, fit: &Fit) -> El<App> {
    let h = log.of(app);
    let t = cx.theme();
    let cols = fit.cols.clone();
    let min_w = fit.min_w;
    let sorted = if h.sort.column == TrafficSortColumn::Value {
        h.sort_by.map(|i| COLS.len() + i)
    } else {
        COLS.iter().position(|k| k.sort == h.sort.column)
    };
    let descending = h.sort.descending;
    let dark = t.scheme == weft::Scheme::Dark;
    // A renamed column redraws the head.
    let mut named = DefaultHasher::new();
    h.own.iter().for_each(|c| c.title.hash(&mut named));
    let named = named.finish();
    let version = version(
        &[
            sorted.unwrap_or(COLS.len()) as u64,
            u64::from(descending),
            fit.stamp,
            u64::from(dark),
            named,
        ],
        cx.language(),
    );
    let ink = Ink::of(t);
    let strong = t.colors.text_strong;
    let titles: Vec<String> = cols
        .iter()
        .map(|&(ci, _)| match COLS.get(ci) {
            Some(c) => cx.text(c.title_key).to_string(),
            None => h.own.get(ci - COLS.len()).map_or_else(String::new, |c| {
                ui::text::sanitize_display(c.title.as_str())
            }),
        })
        .collect();

    memo(format!("{}:head", log.key("grid")), version, move || {
        let mut cells = Vec::with_capacity(cols.len());
        for (d, (&(ci, w), title)) in cols.iter().zip(titles).enumerate() {
            let column = id_of(ci);
            let on = sorted == Some(ci);
            let numeric = matches!(column.as_ref(), "id" | "length" | "duration");
            let mut cell = grid::header_cell(&ink, d, w, &title, numeric)
                .key(format!("{}:h:{column}", log.key("grid")))
                .label(title)
                .gap(ui::space::XS)
                .hover_fill(ink.hover)
                .cursor(Cursor::Pointer)
                .on_press_with(move |s: &mut App, _| sort_by(s, log, ci));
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
            cells.push(cell);
        }
        grid::head_row(&ink, min_w, cells)
    })
}

fn sort_by(app: &mut App, log: Log, col: usize) {
    let Some((column, by, descending)) = next_sort(log.of_mut(app), col) else {
        return;
    };
    let h = log.of_mut(app);
    h.sort.column = column;
    h.sort.descending = descending;
    h.sort_by = by;
    super::reload(app, log);
}

/// A press on row `id`: with Shift the range from the anchor, with the shortcut key one more
/// or one less, else only it.
fn click(app: &mut App, act: &mut Act, log: Log, id: i64) {
    act.focus(log.key("grid"));
    let m = act.mods();
    let h = log.of_mut(app);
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
    actions::on_selection(app, act, log, true);
}

/// The keys of the grid: the arrows, Page Up and Down, Home and End move the choice (Shift
/// grows it from the anchor), Space and the shortcut key with Space choose, the shortcut key
/// with A chooses all, Enter sends the row to Repeater. A key that changes nothing says so,
/// so the view does not run for it.
fn on_key(app: &mut App, act: &mut Act, log: Log, ev: &KeyEvent, row_h: f32) -> bool {
    let m = ev.mods;
    let h = log.of_mut(app);
    let n = h.rows.len();
    if n == 0 || m.alt {
        act.view_unchanged();
        return false;
    }
    if let Some(to) = message::send_key(ev) {
        let Some(id) = h.grid.current() else {
            act.view_unchanged();
            return false;
        };
        actions::send_to(app, act, log, to, id);
        return true;
    }
    let at = h
        .grid
        .active
        .and_then(|a| h.rows.iter().position(|r| r.data.record.id == a));
    let page = grid::page_rows(&log.key("grid"), row_h, row_h);
    let target = grid::nav_target(ev, at, n, page);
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
        act.scroll_to_row(log.key("grid"), to + 1, Align::Stretch);
        actions::on_selection(app, act, log, false);
        return true;
    }
    match ev.key.as_str() {
        "Delete" | "Backspace" if !m.cmd && !m.shift => {
            let ids = log.of_mut(app).chosen();
            if ids.is_empty() {
                act.view_unchanged();
                return false;
            }
            actions::ask_delete(app, log, ids);
            true
        }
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
            actions::on_selection(app, act, log, true);
            true
        }
        "a" | "A" if m.cmd && !m.shift => {
            let ids: Vec<i64> = h.rows.iter().map(|r| r.data.record.id).collect();
            h.grid.all(&ids);
            actions::on_selection(app, act, log, true);
            true
        }
        "Enter" if !m.shift && !m.cmd => {
            let id = h.grid.current();
            if id.is_none() {
                act.view_unchanged();
                return false;
            }
            actions::send_to_repeater(app, act, log, id);
            true
        }
        _ => {
            act.view_unchanged();
            false
        }
    }
}

/// React's `nextSort`: the active column flips; another starts ascending, id and time
/// newest first. The store's sort, the own column sorted by, and the direction.
fn next_sort(h: &State, col: usize) -> Option<(TrafficSortColumn, Option<usize>, bool)> {
    let (column, by) = match COLS.get(col) {
        Some(k) => (k.sort, None),
        None => {
            let i = col - COLS.len();
            h.own.get(i)?;
            (TrafficSortColumn::Value, Some(i))
        }
    };
    let descending = if h.sort.column == column && (by.is_none() || h.sort_by == by) {
        !h.sort.descending
    } else {
        matches!(column, TrafficSortColumn::Id | TrafficSortColumn::Time)
    };
    Some((column, by, descending))
}

pub fn view(app: &App, cx: &Cx, log: Log) -> El<App> {
    let h = log.of(app);
    let t = cx.theme();
    let ids: Rc<[i64]> = h.rows.iter().map(|r| r.data.record.id).collect();
    let count = ids.len();
    let keep = h.note_edit.as_ref().map(|_| NOTE);
    let mut shown = h.shown;
    shown[ACCOUNT] &= !h.accounts.is_empty();
    shown[DEVICE] &= !h.devices.is_empty();
    let fit = Rc::new(fit(
        &shown,
        h.own.len(),
        app.pane_width(cx, log.pane()),
        keep,
    ));
    let ncols = fit.cols.len();
    let row_h = Ink::of(t).row_h;
    let gk = log.key("grid");
    let (row_key, scroll_key) = (gk.clone(), gk.clone());
    let words = Rc::new(CellWords {
        strings: cx.strings().clone(),
    });
    let mut grid = list(
        &gk,
        count + 1,
        move |i| match i.checked_sub(1).and_then(|p| ids.get(p)) {
            Some(id) => format!("{row_key}:r{id}"),
            None => format!("{row_key}:head"),
        },
        move |s: &App, cx: &Cx, i| match i.checked_sub(1) {
            Some(pos) => body_row(s, cx, log, &fit, &words, pos),
            None => header(s, cx, log, &fit),
        },
    )
    .role(Role::Grid)
    .label(cx.text("history.grid.name"))
    .a11y_grid(count + 1, ncols)
    .multiselectable()
    .estimate(move |_| row_h)
    .sticky_header_rows(1, |_| 0)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .focusable()
    .focus_ring(weft::Color::TRANSPARENT)
    .on_key_with(move |s: &mut App, a: &mut Act, ev: &KeyEvent| on_key(s, a, log, ev, row_h))
    .on_scroll_with(move |s: &mut App, a: &mut Act, st: ScrollState| {
        // Scrolling moves what is drawn, not what the view reads, unless a page is read or an
        // edge's fade comes or goes.
        let near_end = st.content.h - (st.offset.y + st.viewport.h) < NEAR_END;
        let faded = ui::track(&scroll_key, &st);
        if !(near_end && super::load_more(s, log)) && !faded {
            a.view_unchanged();
        }
    });
    if let Some(id) = h.grid.active.filter(|id| h.grid.contains(*id)) {
        grid = grid.active_descendant(format!("{gk}:r{id}"));
    }
    // The items are built only while the menu is open, on the row it was opened on.
    let items = match actions::menu_target(app, log).filter(|_| h.menu.is_open()) {
        Some(id) => actions::menu(app, cx, log, id),
        None => Vec::new(),
    };
    let grid = ContextMenu::new(log.key("menu"), grid)
        .items(items)
        .bind(&log.of(app).menu, log.menu_get())
        .build(cx);
    // The fades lie over the grid, the top one under its sticky header row.
    col().w_full().h_full().child(grid).children(ui::fades_over(
        cx,
        &gk,
        ui::Surface::Island,
        row_h,
    ))
}

/// The grid, or what stands in its place when there are no rows: loading, a failed query
/// with Retry, nothing captured, nothing matching.
pub fn region(app: &App, cx: &Cx, log: Log) -> El<App> {
    let h = log.of(app);
    if !h.rows.is_empty() {
        return view(app, cx, log);
    }
    if !h.loaded {
        return ui::loading_state(cx, &log.key("loading"), cx.text("history.grid.loading"));
    }
    if let Some(err) = &h.error {
        let words = cx.format("history.grid.failed", &[("error", err)]);
        return ui::error_state(cx, &log.key("error"), &words, move |s: &mut App, _| {
            super::reload(s, log);
        });
    }
    if h.total == 0
        && h.picked.is_none()
        && h.filter.describe().is_empty()
        && h.filter.expression.is_empty()
        && h.filter.search.is_empty()
    {
        return ui::empty_state(
            cx,
            &log.key("empty"),
            cx.text("history.empty.title"),
            Some(cx.text("history.empty.body")),
            Some(shell::open_browser_button(
                app,
                cx,
                &log.key("empty-browser"),
            )),
        );
    }
    let clear = ui::button(
        cx,
        &log.key("empty-clear"),
        cx.text("history.empty.clear"),
        ui::Kind::Quiet,
    )
    .on_press(move |s: &mut App, _| actions::reset_filter(s, log))
    .build(cx);
    ui::empty_scene(
        cx,
        &log.key("empty"),
        ui::Art::NoResults,
        cx.text("history.empty.no_match"),
        None,
        Some(clear),
    )
}

/// What a saved column list says to turn the account column off: a list saved before that
/// column existed names nothing about it, and shows it.
const NO_ACCOUNT: &str = "-account";

/// Show the columns in `ids`, in catalog order.
pub fn apply_columns(shown: &mut Shown, ids: &[String]) {
    for (on, k) in shown.iter_mut().zip(&COLS) {
        *on = ids.iter().any(|id| id == k.id);
    }
    shown[ACCOUNT] = !ids.iter().any(|id| id == NO_ACCOUNT);
}

/// The ids of the columns shown, in catalog order.
pub fn shown_columns(shown: &Shown) -> Vec<String> {
    COLS.iter()
        .zip(shown)
        .filter(|(_, on)| **on)
        .map(|(k, _)| k.id)
        .chain((!shown[ACCOUNT]).then_some(NO_ACCOUNT))
        .map(str::to_string)
        .collect()
}

pub fn default_columns() -> Vec<String> {
    COLS.iter()
        .filter(|k| k.default_on)
        .map(|k| k.id.to_string())
        .collect()
}
