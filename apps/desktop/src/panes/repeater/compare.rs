//! Compare: the shown answer beside the answer to another send of the same tab. Status, headers
//! and cookies show what differs; the body shows its changed lines with the changed words
//! marked. The diff, its masks and its rows are Comparer's ([`crate::panes::comparer`]).
//!
//! The diff is made off the drawing thread, one at a time. One that lands after the tab, the
//! send or the masks changed is dropped and the one now wanted is made.

use std::borrow::Cow;
use std::ops::Range;
use std::rc::Rc;
use std::sync::Arc;

use domain::HeaderList;
use proxy::replay::RedirectStop;
use proxy::{DiffMasks, compute_text_diff_masked, is_likely_binary};
use weft::{Align, Builtin, Cx, Edges, El, col, el, row};

use super::toolbar::history_label;
use super::{Hop, Open, Restored, Sent, Tab, changed};
use crate::App;
use crate::host::binary_note;
use crate::panes::comparer::{
    DiffMode, LineMark, MAX_RENDERED_DIFF_LINES, MaskSet, SideBySideRow, SideCellKind,
    build_side_by_side_rows, line_row, masks_panel, row_marks, word_marks,
};
use crate::panes::editor::pair::failed_words;
use crate::panes::editor::view as message;
use ui::{self, FadeScroll, Tokens, space};

/// Equal lines kept above and below a changed one.
const CONTEXT: usize = 3;
/// A line longer than this is shown in part: one line of several megabytes stalls text layout.
const MAX_LINE: usize = 2000;
/// What is kept of a long line on each side of a change.
const AROUND: usize = 200;
/// A part stops adding rows past this much text, for the same reason.
const MAX_TEXT: usize = 128 * 1024;
/// A pane narrower than this can give a half too little room for the word "Compare".
const WORDS_MIN_W: f32 = 680.0;
/// The widest the choice of a send gets, and the narrowest.
const SEND_W: (f32, f32) = (96.0, 320.0);
const MASKS_KEY: &str = "repeater-compare-masks";

/// The send the shown one is compared with.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum With {
    /// The one before it, whichever is shown.
    #[default]
    Previous,
    /// The one sent at this time.
    Send(i64),
}

/// A tab's Compare choices.
#[derive(Debug, Clone, Default, PartialEq)]
pub(super) struct Compare {
    pub(super) on: bool,
    pub(super) with: With,
    pub(super) masks: MaskSet,
}

/// What a comparison is made from. It holds the answers, so that an address names one.
#[derive(Clone)]
struct Job {
    left: Arc<Hop>,
    right: Arc<Hop>,
    masks: Arc<DiffMasks>,
}

impl Job {
    fn wanted(tab: &Tab) -> Option<Job> {
        if !tab.compare.on {
            return None;
        }
        let (left, right) = sides(tab).ok()?;
        Some(Job {
            left: Arc::clone(left.hop),
            right: Arc::clone(right.hop),
            masks: Arc::clone(tab.compare.masks.rules()),
        })
    }

    fn same(&self, other: &Job) -> bool {
        Arc::ptr_eq(&self.left, &other.left)
            && Arc::ptr_eq(&self.right, &other.right)
            && Arc::ptr_eq(&self.masks, &other.masks)
    }
}

/// The last comparison made, and whether one is being made.
#[derive(Default)]
pub(super) struct Latest {
    done: Option<(Job, Result<Rc<Compared>, String>)>,
    running: bool,
}

// ---- Which two answers ---------------------------------------------------------------------

/// One of the two answers: the number of its send, as the history shows it, and the response.
struct Side<'a> {
    n: usize,
    sent: &'a Sent,
    hop: &'a Arc<Hop>,
}

/// Why there are no two answers to compare.
enum Why<'a> {
    Unsent,
    /// The tab's first send is shown; `others`: the tab has later ones.
    First {
        others: bool,
    },
    /// The chosen send is the one shown.
    Itself,
    /// The tab no longer keeps the chosen send.
    Gone,
    Failed(usize, &'a Sent),
    Missing(usize),
    Reading,
}

/// The place in the tab's sends of the one the shown one is compared with.
fn base_at<'a>(tab: &Tab) -> Result<usize, Why<'a>> {
    let shown = tab
        .cursor
        .filter(|&at| at < tab.sends.len())
        .ok_or(Why::Unsent)?;
    match tab.compare.with {
        With::Previous => shown.checked_sub(1).ok_or(Why::First {
            others: tab.sends.len() > 1,
        }),
        With::Send(at) => match tab.sends.iter().position(|s| s.sent_at_ms == at) {
            Some(i) if i == shown => Err(Why::Itself),
            Some(i) => Ok(i),
            None => Err(Why::Gone),
        },
    }
}

/// The send whose answers a comparison needs besides the shown one's.
pub(super) fn base(tab: &Tab) -> Option<&Sent> {
    if !tab.compare.on {
        return None;
    }
    tab.sends.get(base_at(tab).ok()?)
}

/// The answer of send `at`: of the redirect hop chosen in the shown send when it has that one,
/// else its last.
fn side(tab: &Tab, at: usize) -> Result<Side<'_>, Why<'_>> {
    let sent = tab.sends.get(at).ok_or(Why::Gone)?;
    let hop = tab
        .hop
        .and_then(|i| sent.hops.get(i))
        .or_else(|| sent.hops.last())
        .ok_or(Why::Failed(at + 1, sent))?;
    match hop.restored {
        Restored::Live => Ok(Side {
            n: at + 1,
            sent,
            hop,
        }),
        Restored::Pending => Err(Why::Reading),
        Restored::Missing => Err(Why::Missing(at + 1)),
    }
}

/// The chosen answer and the shown one.
fn sides(tab: &Tab) -> Result<(Side<'_>, Side<'_>), Why<'_>> {
    let base = base_at(tab)?;
    let right = side(tab, tab.cursor.ok_or(Why::Unsent)?)?;
    Ok((side(tab, base)?, right))
}

// ---- The diff, off the drawing thread ------------------------------------------------------

/// Starts the comparison the shown tab wants, unless it is made or one is being made: that one
/// starts the next when it lands.
pub(super) fn refresh(app: &mut App) {
    // Without these `App::spawn` runs nothing, and the comparison would never land.
    let can_run = app.host.is_some() && app.ui.is_some();
    let r = &mut app.repeater;
    let Some(job) = r.tab().and_then(Job::wanted) else {
        r.compared.done = None;
        return;
    };
    let made = (r.compared.done.as_ref()).is_some_and(|(done, _)| done.same(&job));
    if made || r.compared.running || !can_run {
        return;
    }
    r.compared.running = true;
    let work = job.clone();
    app.spawn(
        async move {
            tokio::task::spawn_blocking(move || compare(&work.left, &work.right, &work.masks))
                .await
                .map_err(|e| e.to_string())
        },
        move |app, _, out| {
            let r = &mut app.repeater;
            r.compared.running = false;
            let wanted = r.tab().and_then(Job::wanted);
            if wanted.is_some_and(|w| w.same(&job)) {
                r.compared.done = Some((job, out.map(Rc::new)));
            }
            refresh(app);
        },
    );
}

/// One row to draw, after `skipped` equal ones left out.
#[derive(Debug)]
struct Line {
    skipped: usize,
    row: SideBySideRow,
    marks: (LineMark, LineMark),
}

/// The rows of one part of the answers; none when it does not differ.
#[derive(Debug, Default)]
struct Rows {
    lines: Vec<Line>,
    /// Equal rows left out after the last.
    after: usize,
    /// Rows kept and rows there are, when not all are kept.
    more: Option<(usize, usize)>,
    /// Lines too long for their words to be marked.
    unmarked: usize,
    /// A long line is shown in part.
    shortened: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    Binary(usize),
    Text(usize),
}

/// What differs between two answers.
#[derive(Debug, Default)]
pub(super) struct Compared {
    status: Rows,
    headers: Rows,
    cookies: Rows,
    body: Rows,
    /// The bodies differ and cannot be shown as lines.
    bytes: Option<(BodyKind, BodyKind)>,
    /// The bodies differ in line ends only.
    line_ends: bool,
    /// The bodies were compared up to the diff's limit.
    limit: bool,
    /// The masks hid a difference.
    masked: bool,
}

impl Compared {
    fn differs(&self) -> bool {
        self.bytes.is_some()
            || self.line_ends
            || [&self.status, &self.headers, &self.cookies, &self.body]
                .iter()
                .any(|part| !part.lines.is_empty())
    }
}

/// What differs between the answers `left` and `right`, the matches of `masks` ignored.
fn compare(left: &Hop, right: &Hop, masks: &DiffMasks) -> Compared {
    let mut out = Compared::default();
    if left.status != right.status {
        let words = |hop: &Hop| format!("HTTP {}", hop.status);
        out.status = laid_out(
            vec![changed_row(words(left), words(right))],
            &DiffMasks::default(),
        );
    }
    let (rows, masked) = fields(&headers(&left.headers), &headers(&right.headers), masks);
    out.headers = laid_out(rows, masks);
    out.masked |= masked;
    let (rows, masked) = fields(&cookies(&left.headers), &cookies(&right.headers), masks);
    out.cookies = laid_out(rows, masks);
    out.masked |= masked;
    bodies(left, right, masks, &mut out);
    out
}

fn changed_row(left: String, right: String) -> SideBySideRow {
    SideBySideRow {
        left_line: None,
        left_text: left,
        left_kind: SideCellKind::Removed,
        right_line: None,
        right_text: right,
        right_kind: SideCellKind::Added,
    }
}

fn is_changed(row: &SideBySideRow) -> bool {
    row.left_kind != SideCellKind::Equal || row.right_kind != SideCellKind::Equal
}

/// A header line: what it is matched by, its name as it came and its value.
type Field<'a> = (Cow<'a, str>, &'a str, &'a str);

/// The headers but the cookies, matched by name whatever its case.
fn headers(list: &HeaderList) -> Vec<Field<'_>> {
    list.iter()
        .filter(|(name, _)| !name.eq_ignore_ascii_case("set-cookie"))
        .map(|(name, value)| (Cow::Owned(name.to_ascii_lowercase()), name, value))
        .collect()
}

/// The cookies set, matched by cookie name.
fn cookies(list: &HeaderList) -> Vec<Field<'_>> {
    list.iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("set-cookie"))
        .map(|(name, value)| {
            let cookie = value.split(['=', ';']).next().unwrap_or_default().trim();
            (Cow::Borrowed(cookie), name, value)
        })
        .collect()
}

/// The values that differ, name by name, every value of a repeated name in its order; and
/// whether a mask hid a difference. The order of different names is not compared.
fn fields(
    left: &[Field<'_>],
    right: &[Field<'_>],
    masks: &DiffMasks,
) -> (Vec<SideBySideRow>, bool) {
    let mut names: Vec<&str> = Vec::new();
    for (key, ..) in left.iter().chain(right) {
        if !names.contains(&key.as_ref()) {
            names.push(key);
        }
    }
    let (mut rows, mut masked) = (Vec::new(), false);
    for key in names {
        let of = |all: &[Field<'_>]| -> Vec<String> {
            // Both sides write the name one way, so that its case is not a difference.
            let name = (right.iter().chain(left).find(|f| f.0 == key)).map_or(key, |f| f.1);
            all.iter()
                .filter(|f| f.0 == key)
                .map(|(_, _, value)| format!("{name}: {value}"))
                .collect()
        };
        let (l, r) = (of(left), of(right));
        if l == r {
            continue;
        }
        let diff = text_rows(&l.join("\n"), &r.join("\n"), masks);
        masked |= diff.masked;
        rows.extend(
            diff.rows
                .into_iter()
                .filter(is_changed)
                .map(|row| SideBySideRow {
                    left_line: None,
                    right_line: None,
                    ..row
                }),
        );
    }
    (rows, masked)
}

struct TextRows {
    rows: Vec<SideBySideRow>,
    masked: bool,
    /// The texts are longer than the diff reads.
    cut: bool,
}

/// The line diff of two texts as rows, and whether a mask made two different lines equal.
fn text_rows(left: &str, right: &str, masks: &DiffMasks) -> TextRows {
    let diff = compute_text_diff_masked(left, right, false, masks);
    let mut rows = build_side_by_side_rows(&diff.lines);
    let mut masked = false;
    if !masks.is_empty() {
        // The diff gives an equal line as the right side has it; a masked one differs.
        let lines: Vec<&str> = left.lines().take(rows.len()).collect();
        for row in rows.iter_mut().filter(|r| !is_changed(r)) {
            let own = (row.left_line).and_then(|n| lines.get(n.checked_sub(1)?));
            if let Some(own) = own.filter(|own| **own != row.left_text) {
                row.left_text = (*own).to_string();
                masked = true;
            }
        }
    }
    TextRows {
        rows,
        masked,
        cut: diff.truncated,
    }
}

/// A body as text, decoded; `None` when it is not text or is too large to decode.
fn body_text(hop: &Hop) -> Option<Cow<'_, str>> {
    if !hop.body_text.is_empty() || hop.body.is_empty() {
        return Some(Cow::Borrowed(&hop.body_text));
    }
    // A body over the decoder's limit has no text: one that came unpacked is still text.
    let packed = (hop.headers.get_joined("content-encoding")).is_some_and(|codings| {
        codings
            .split(',')
            .map(str::trim)
            .any(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity"))
    });
    (!packed && !is_likely_binary(&hop.body)).then(|| String::from_utf8_lossy(&hop.body))
}

fn bodies(left: &Hop, right: &Hop, masks: &DiffMasks, out: &mut Compared) {
    if left.body == right.body && left.body_text == right.body_text {
        return;
    }
    let texts = (body_text(left), body_text(right));
    let (Some(l), Some(r)) = &texts else {
        if left.body != right.body {
            let kind = |hop: &Hop, text: &Option<Cow<'_, str>>| match text {
                Some(_) => BodyKind::Text(hop.body.len()),
                None => BodyKind::Binary(hop.body.len()),
            };
            out.bytes = Some((kind(left, &texts.0), kind(right, &texts.1)));
        }
        return;
    };
    if l == r {
        // Bytes that are not UTF-8 read as the same mark whatever they are.
        if l.contains('\u{fffd}') {
            out.bytes = Some((
                BodyKind::Text(left.body.len()),
                BodyKind::Text(right.body.len()),
            ));
        }
        return;
    }
    let diff = text_rows(l, r, masks);
    out.masked |= diff.masked;
    out.limit = diff.cut;
    if !diff.cut && !diff.rows.iter().any(is_changed) {
        // The line diff reads `\r\n` as `\n`, and a last line with or without its end the same.
        out.line_ends = !line_ends(l).eq(line_ends(r));
    }
    out.body = laid_out(diff.rows, masks);
}

fn line_ends(text: &str) -> impl Iterator<Item = &str> {
    text.split_inclusive('\n').map(|line| {
        let words = (line.strip_suffix("\r\n"))
            .or_else(|| line.strip_suffix('\n'))
            .unwrap_or(line);
        &line[words.len()..]
    })
}

/// The changed rows and the equal ones near them, marked, up to what can be drawn at once.
fn laid_out(rows: Vec<SideBySideRow>, masks: &DiffMasks) -> Rows {
    let changed: Vec<bool> = rows.iter().map(is_changed).collect();
    let mut out = Rows::default();
    if !changed.contains(&true) {
        return out;
    }
    let near = |i: usize| {
        let end = (i + CONTEXT + 1).min(changed.len());
        changed[i.saturating_sub(CONTEXT)..end].contains(&true)
    };
    let (mut skipped, mut text) = (0, 0);
    for (i, row) in rows.into_iter().enumerate() {
        if !near(i) {
            skipped += 1;
            continue;
        }
        if out.lines.len() == MAX_RENDERED_DIFF_LINES || text >= MAX_TEXT {
            let total = (0..changed.len()).filter(|&i| near(i)).count();
            out.more = Some((out.lines.len(), total));
            return out;
        }
        let line = marked(row, std::mem::take(&mut skipped), masks, &mut out);
        text += line.row.left_text.len() + line.row.right_text.len();
        out.lines.push(line);
    }
    out.after = skipped;
    out
}

/// A row with its changed words marked, its long lines shortened.
fn marked(mut row: SideBySideRow, skipped: usize, masks: &DiffMasks, rows: &mut Rows) -> Line {
    let marks = row_marks(DiffMode::Words, std::slice::from_ref(&row), false, masks)
        .pop()
        .unwrap_or((LineMark::None, LineMark::None));
    let (mut left, mut right) = marks;
    let paired = row.left_kind == SideCellKind::Removed && row.right_kind == SideCellKind::Added;
    if paired && !masks.is_empty() && matches!(right, LineMark::Words { .. }) {
        // The word diff gives equal words as its first text has them, and masked ones differ.
        right = word_marks(&row.right_text, &row.left_text, false, masks).0;
    }
    if left == LineMark::TooLong {
        rows.unmarked += 1;
        let at = first_difference(&row.left_text, &row.right_text);
        row.left_text = part_from(&row.left_text, at);
        row.right_text = part_from(&row.right_text, at);
    }
    rows.shortened |= shorten(&mut row.left_text, &mut left);
    rows.shortened |= shorten(&mut row.right_text, &mut right);
    Line {
        skipped,
        row,
        marks: (left, right),
    }
}

/// The last place in `text` at or before `at` that a character starts at.
fn boundary(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn first_difference(left: &str, right: &str) -> usize {
    let same = (left.bytes().zip(right.bytes()))
        .take_while(|(l, r)| l == r)
        .count();
    boundary(left, same)
}

/// The part of a line with no word marks that holds its first difference, `at`.
fn part_from(text: &str, at: usize) -> String {
    let start = boundary(text, at.saturating_sub(AROUND));
    let end = boundary(text, start + MAX_LINE - AROUND);
    let before = if start > 0 { "…" } else { "" };
    let after = if end < text.len() { "…" } else { "" };
    format!("{before}{}{after}", &text[start..end])
}

/// Cuts a long line to its changes and the text around each, "…" for what is left out. True
/// when it did.
fn shorten(text: &mut String, mark: &mut LineMark) -> bool {
    match mark {
        LineMark::Words { text, ranges } if text.len() > MAX_LINE => {
            (*text, *ranges) = excerpt(text, ranges);
            true
        }
        LineMark::None | LineMark::Whole if text.len() > MAX_LINE => {
            *text = excerpt(text, &[]).0;
            true
        }
        _ => false,
    }
}

fn excerpt(text: &str, ranges: &[Range<usize>]) -> (String, Vec<Range<usize>>) {
    let start = 0..0;
    let changes = if ranges.is_empty() {
        std::slice::from_ref(&start)
    } else {
        ranges
    };
    let (mut out, mut marks) = (String::new(), Vec::new());
    let mut at = 0;
    for (i, change) in changes.iter().enumerate() {
        let from = boundary(text, change.start.saturating_sub(AROUND)).max(at);
        if from > at {
            out.push('…');
        }
        out.push_str(&text[from..change.start]);
        let end = boundary(text, change.end.min(change.start + MAX_LINE));
        let mark = out.len();
        out.push_str(&text[change.start..end]);
        if end > change.start {
            marks.push(mark..out.len());
        }
        at = end;
        if end < change.end {
            break;
        }
        let next = changes.get(i + 1).map_or(text.len(), |c| c.start);
        let tail = boundary(text, (end + AROUND).min(next));
        out.push_str(&text[end..tail]);
        at = tail;
        if out.len() >= MAX_LINE {
            break;
        }
    }
    if at < text.len() {
        out.push('…');
    }
    (out, marks)
}

// ---- The view ------------------------------------------------------------------------------

fn edit(app: &mut App, change: impl FnOnce(&mut Compare)) {
    if let Some(tab) = app.repeater.tab_mut() {
        change(&mut tab.compare);
    }
    changed(app);
}

/// The switch in the response's strip; `width` is the pane's.
pub(super) fn switch(cx: &Cx, tab: &Tab, width: f32) -> El<App> {
    const KEY: &str = "repeater-compare";
    let (on, words) = (tab.compare.on, cx.text("repeater.compare"));
    let set = |app: &mut App, on: bool| {
        app.repeater.open = None;
        edit(app, |c| c.on = on);
    };
    if width < WORDS_MIN_W {
        return ui::icon_button(cx, KEY, words, Builtin::GitFork)
            .selected(on)
            .on_press(move |s: &mut App, _| set(s, !on))
            .build(cx)
            .shrink(0.0);
    }
    ui::chip_toggle(cx, KEY, words, on)
        .on_change(move |s: &mut App, _, on| set(s, on))
        .build(cx)
        .shrink(0.0)
}

/// The comparison, in the response's place. `width` is the half's.
pub(super) fn view(app: &App, cx: &Cx, tab: &Tab, width: f32) -> El<App> {
    // With one send there is nothing to choose.
    let bar = (tab.sends.len() > 1).then(|| bar(app, cx, tab, width));
    let body = match sides(tab) {
        Err(why) => no_pair(cx, why),
        Ok((left, right)) => answers(app, cx, tab, &left, &right),
    };
    col()
        .key("repeater-compare-view")
        .children(bar)
        .child(body.w_full().grow(1.0).h(0.0))
}

/// The send to compare with, and the masks.
fn bar(app: &App, cx: &Cx, tab: &Tab, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let open = app.repeater.open;
    let label = cx.text("repeater.compare.with");
    let mut options = vec![cx.text("repeater.previous_send").to_string()];
    options.extend((tab.sends.iter().enumerate()).map(|(i, s)| history_label(cx, i + 1, s)));
    let selected = match tab.compare.with {
        With::Previous => Some(0),
        With::Send(at) => (tab.sends.iter().position(|s| s.sent_at_ms == at)).map(|i| i + 1),
    };
    let choices: Vec<With> = std::iter::once(With::Previous)
        .chain(tab.sends.iter().map(|s| With::Send(s.sent_at_ms)))
        .collect();
    let used = tk.inset + space::SM + tk.control_h + 3.0 * tk.gap;
    let room = width - used - ui::text_w(tk.text.label.size, label);
    let send = ui::select("repeater-compare-with", label)
        .options(options)
        .selected(selected)
        .max_w(room.clamp(SEND_W.0, SEND_W.1))
        .open(open == Some(Open::CompareWith))
        .on_open(|s: &mut App, on| s.repeater.open = on.then_some(Open::CompareWith))
        .on_choose(move |s: &mut App, i| {
            s.repeater.open = None;
            if let Some(&with) = choices.get(i) {
                edit(s, |c| c.with = with);
            }
        })
        .build(cx);
    let masks_open = open == Some(Open::CompareMasks);
    let masks = ui::icon_button(cx, MASKS_KEY, cx.text("comparer.masks"), Builtin::Sliders)
        .selected(masks_open || tab.compare.masks.count() > 0)
        .expanded(masks_open)
        .on_press(move |s: &mut App, _| {
            s.repeater.open = (!masks_open).then_some(Open::CompareMasks);
        })
        .build(cx)
        .tooltip(cx.text("comparer.masks.tip"))
        .shrink(0.0)
        .children(masks_open.then(|| {
            masks_panel(
                cx,
                MASKS_KEY,
                cx.text("repeater.compare.masks_help"),
                &tab.compare.masks,
                |s, text| {
                    edit(s, |c| {
                        c.masks.set(text);
                    });
                },
                |s| s.repeater.open = None,
            )
        }));
    row()
        .key("repeater-compare-bar")
        .w_full()
        .shrink(0.0)
        .h(tk.bar_h)
        // The last control ends where the strip's does.
        .pad_edges(Edges {
            top: 0.0,
            right: space::SM,
            bottom: 0.0,
            left: tk.inset,
        })
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::text::label(t, label).shrink(0.0))
        .child(send)
        .child(el().grow(1.0))
        .child(masks)
}

/// Why there is nothing to compare, and what to do about it.
fn no_pair(cx: &Cx, why: Why<'_>) -> El<App> {
    const KEY: &str = "repeater-compare-none";
    let nothing = |help: &str| {
        let title = cx.text("repeater.compare.nothing");
        ui::empty_state(cx, KEY, title, Some(cx.text(help)), None)
    };
    let pick = cx.text("repeater.compare.pick");
    match why {
        Why::Unsent => nothing("repeater.compare.unsent"),
        Why::First { others: false } => nothing("repeater.compare.first"),
        Why::First { others: true } => nothing("repeater.compare.first_of"),
        Why::Itself => ui::empty_words(cx, KEY, cx.text("repeater.compare.itself"), pick),
        Why::Gone => ui::empty_words(cx, KEY, cx.text("repeater.compare.gone"), pick),
        Why::Failed(n, sent) => ui::empty_words(
            cx,
            KEY,
            &cx.format("repeater.compare.send_failed", &[("n", &n)]),
            &failed_words(&super::view::error_words(sent)),
        ),
        Why::Missing(n) => ui::empty_words(
            cx,
            KEY,
            &cx.format("repeater.compare.missing", &[("n", &n)]),
            pick,
        ),
        Why::Reading => message::empty(cx.theme(), KEY, cx.text("repeater.response.reading")),
    }
}

fn answers(app: &App, cx: &Cx, tab: &Tab, left: &Side<'_>, right: &Side<'_>) -> El<App> {
    const KEY: &str = "repeater-compare-result";
    let t = cx.theme();
    let made = Job::wanted(tab).and_then(|job| {
        let (done, out) = app.repeater.compared.done.as_ref()?;
        done.same(&job).then_some(out)
    });
    let out = match made {
        None => return message::empty(t, KEY, cx.text("repeater.compare.working")),
        Some(Err(e)) => {
            let words = cx.format("repeater.compare.failed", &[("error", e)]);
            return message::failed(t, KEY, &words);
        }
        Some(Ok(out)) => out,
    };
    let unsure = unsure(cx, [left, right], out);
    if out.differs() {
        return differences(cx, [left, right], out, &unsure);
    }
    let (title, help) = if !unsure.is_empty() {
        (cx.text("repeater.compare.unsure"), unsure.join("\n"))
    } else if out.masked {
        (
            cx.text("repeater.compare.same_masked"),
            cx.text("repeater.compare.same_masked_help").to_string(),
        )
    } else {
        (
            cx.text("repeater.compare.same"),
            cx.text("repeater.compare.same_help").to_string(),
        )
    };
    ui::empty_words(cx, KEY, title, &help)
}

/// Why finding no difference would not mean that the answers are equal.
fn unsure(cx: &Cx, sides: [&Side<'_>; 2], out: &Compared) -> Vec<String> {
    let mut why = Vec::new();
    for side in sides {
        if let Some(cut) = &side.hop.cut {
            why.push(cx.format("repeater.compare.cut", &[("n", &side.n), ("why", cut)]));
        }
        if side.sent.stop == RedirectStop::Failed {
            let error = super::view::error_words(side.sent);
            why.push(cx.format(
                "repeater.compare.chain",
                &[("n", &side.n), ("error", &error)],
            ));
        }
    }
    if out.limit {
        why.push(cx.text("comparer.cut").to_string());
    }
    why
}

fn differences(cx: &Cx, sides: [&Side<'_>; 2], out: &Compared, unsure: &[String]) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let names = sides.map(|side| {
        let name = history_label(cx, side.n, side.sent);
        row()
            .w(0.0)
            .grow(1.0)
            .pad_xy(tk.gap, 0.0)
            .pad_start(tk.inset)
            .child(
                ui::text::label(t, name.as_str())
                    .w(0.0)
                    .grow(1.0)
                    .tooltip(name),
            )
    });
    let parts = [
        ("status", "repeater.compare.status", &out.status),
        ("headers", "repeater.compare.headers", &out.headers),
        ("cookies", "repeater.compare.cookies", &out.cookies),
        ("body", "repeater.compare.body", &out.body),
    ];
    let mut list = col()
        .fade_scroll_y(cx, "repeater-compare-scroll", ui::Surface::Well)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .pad_xy(0.0, space::SM)
        .children(notes(cx, out, unsure));
    for (id, title, rows) in parts {
        let body = id == "body";
        let opaque = out.bytes.filter(|_| body);
        let line_ends = body && out.line_ends;
        if rows.lines.is_empty() && opaque.is_none() && !line_ends {
            continue;
        }
        list = list.child(
            row()
                .w_full()
                .shrink(0.0)
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .align(Align::Center)
                .child(ui::text::body_strong(t, cx.text(title))),
        );
        if let Some((l, r)) = opaque {
            let words = |kind| match kind {
                BodyKind::Binary(n) => binary_note(n),
                BodyKind::Text(n) => cx.format("repeater.compare.text_body", &[("n", &n)]),
            };
            let marks = (LineMark::Whole, LineMark::Whole);
            let both = changed_row(words(l), words(r));
            list = list
                .child(line_row(
                    cx,
                    "repeater-compare-bytes".into(),
                    &both,
                    &marks,
                    false,
                ))
                .child(caption(cx, cx.text("repeater.compare.bytes")));
        }
        if line_ends {
            list = list.child(caption(cx, cx.text("repeater.compare.line_ends")));
        }
        list = list.children(part_rows(cx, id, rows, body));
    }
    col()
        .key("repeater-compare-result")
        .child(
            row()
                .w_full()
                .shrink(0.0)
                .h(tk.row_h)
                .align(Align::Center)
                .children(names),
        )
        .child(list)
}

/// What the comparison leaves out, over its rows.
fn notes(cx: &Cx, out: &Compared, unsure: &[String]) -> Option<El<App>> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let parts = [&out.status, &out.headers, &out.cookies, &out.body];
    let unmarked: usize = parts.iter().map(|p| p.unmarked).sum();
    let mut notes: Vec<El<App>> = (unsure.iter().enumerate())
        .map(|(i, why)| ui::form::warning(t, &format!("repeater-compare-unsure-{i}"), why))
        .collect();
    let mut note = |words: String| notes.push(ui::text::label(t, words).max_lines(3));
    if out.masked {
        note(cx.text("repeater.compare.masked").to_string());
    }
    if unmarked > 0 {
        let n = [("n", &unmarked as &dyn std::fmt::Display)];
        note(cx.plural("repeater.compare.unmarked", unmarked as f64, &n));
    }
    if parts.iter().any(|p| p.shortened) {
        note(cx.text("repeater.compare.shortened").to_string());
    }
    (!notes.is_empty()).then(|| {
        col()
            .key("repeater-compare-notes")
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::XS)
            .gap(space::XS)
            .children(notes)
    })
}

fn caption(cx: &Cx, words: &str) -> El<App> {
    let t = cx.theme();
    row()
        .w_full()
        .shrink(0.0)
        .pad_xy(Tokens::of(t).inset, space::XS)
        .child(ui::text::caption(t, words).max_lines(2))
}

fn part_rows(cx: &Cx, id: &str, rows: &Rows, numbered: bool) -> Vec<El<App>> {
    let same = |n: usize| {
        (n > 0).then(|| {
            caption(
                cx,
                &cx.plural("comparer.same_lines", n as f64, &[("n", &n)]),
            )
        })
    };
    let mut out = Vec::with_capacity(rows.lines.len() + 1);
    for (i, line) in rows.lines.iter().enumerate() {
        out.extend(same(line.skipped));
        let key = format!("repeater-compare-{id}-{i}");
        out.push(line_row(cx, key, &line.row, &line.marks, numbered));
    }
    out.extend(same(rows.after));
    if let Some((shown, total)) = rows.more {
        out.push(caption(
            cx,
            &cx.format(
                "comparer.first_rows",
                &[("shown", &shown), ("total", &total)],
            ),
        ));
    }
    out
}

#[cfg(test)]
#[path = "compare_tests.rs"]
mod tests;
