//! Comparer pane: a list of items (pasted, picked from recent traffic or sent from another
//! tool), any two of them marked A and B, and their word, line or byte diff side by side.

use std::ops::Range;
use std::rc::Rc;

use domain::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use proxy::{
    ByteDiffResult, DiffLine, DiffMasks, DiffOp, DiffResult, WordDiffResult, compute_byte_diff,
    compute_text_diff_masked, compute_word_diff_masked,
};
use weft::kit::{MenuOption, Tone};
use weft::{
    Act, Align, Builtin, Color, Cursor, Cx, El, Family, Role, Shortcuts, Span, Strings, col, el,
    rich, row, span, text,
};

use crate::App;
use crate::panes::Pane;
use crate::panes::message::{Message, Part};
use ui::{self, FadeScroll, Kind, Size, Tokens, form, grid, space};

const DEFAULT_LEFT: &str =
    "HTTP/1.1 200 OK\nX-Role: user_a\n{\"invoice_id\": 101, \"owner\": \"alice\"}";
const DEFAULT_RIGHT: &str = "HTTP/1.1 200 OK\nX-Role: user_b\n{\"invoice_id\": 101, \"owner\": \"alice\", \"leaked\": true}";
const MAX_RECENT_TRAFFIC: usize = 40;
const MAX_HEX_VIEW_BYTES: usize = 8 * 1024;
const MAX_LISTED_BYTE_RANGES: usize = 200;
const MAX_RENDERED_DIFF_LINES: usize = 500;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
/// The item list beside the diff (wide) or over it (compact), px.
const LIST_W: f32 = 420.0;
/// The result beside the list needs this much for its strip and legend; a narrower pane puts
/// the list over it.
const RESULT_MIN_W: f32 = 480.0;
/// An A or B mark: room for its letter.
const MARK_W: f32 = 16.0;
/// The recent exchanges in the Add panel scroll past this.
const RECENT_MAX_H: f32 = 192.0;
const LIST_H: f32 = 168.0;
const ADD_PANEL_W: f32 = 420.0;
/// The keys of the mode and layout segments' labels.
const MODES: [&str; 3] = ["comparer.words", "comparer.lines", "comparer.bytes"];
const LAYOUTS: [&str; 2] = ["comparer.side_by_side", "comparer.unified"];

/// How the text modes lay the diff out: A beside B (one scroll, so the sides move together), or
/// one column of lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineLayout {
    SideBySide,
    Unified,
}

/// What marks a line of a text diff: Lines marks a changed line whole, Words marks only the
/// changed words inside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineMark {
    /// An unchanged line, or a side with no line.
    None,
    /// The whole line: its row is tinted.
    Whole,
    /// The whole line, too long for the word diff to cover it (it would cut the line): its row
    /// is tinted like [`LineMark::Whole`] and the strip says so.
    TooLong,
    /// The changed words: `ranges` are byte ranges of `text`, the line as the word diff laid it
    /// out.
    Words {
        text: String,
        ranges: Vec<Range<usize>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffMode {
    Words,
    Lines,
    Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    Mode,
    /// The layout menu, when a narrow result folds its segments.
    Layout,
    /// The masks popover.
    Masks,
}

const MASKS_KEY: &str = "comparer-masks";
const MASKS_W: f32 = 360.0;

#[derive(Debug, Clone)]
pub struct RecentTraffic {
    pub id: i64,
    pub label: String,
    pub answered: bool,
}

/// One text to compare: where it came from and its words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComparerItem {
    pub id: u64,
    pub origin: Origin,
    /// The tool and part a sent item came from, or a file's path; empty for the other origins.
    pub source: String,
    pub text: String,
}

/// How an item got into the list, for the words its source is shown with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Sent by another tool or taken from recent traffic: `source` is its name.
    Given,
    Example,
    Pasted,
    File,
}

impl ComparerItem {
    fn shown_source(&self, words: &Strings) -> String {
        match self.origin {
            Origin::Given => self.source.clone(),
            Origin::Example => words.get("comparer.source.example").to_string(),
            Origin::Pasted => words.get("comparer.source.pasted").to_string(),
            Origin::File => words.format("comparer.source.file", &[("path", &self.source)]),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffSummary {
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
    pub unchanged: usize,
    pub left_bytes: usize,
    pub right_bytes: usize,
    pub unit: &'static str,
    pub truncated: bool,
    pub coarse: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SideCellKind {
    Equal,
    Removed,
    Added,
    Empty,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SideBySideRow {
    pub left_line: Option<usize>,
    pub left_text: String,
    pub left_kind: SideCellKind,
    pub right_line: Option<usize>,
    pub right_text: String,
    pub right_kind: SideCellKind,
}

#[derive(Debug, Clone)]
pub enum ComputedDiff {
    Words(WordDiffResult),
    Lines(DiffResult),
    Bytes(ByteDiffResult),
}

pub struct State {
    mode: DiffMode,
    layout: LineLayout,
    ignore_whitespace: bool,
    open: Option<Open>,
    items: Vec<ComparerItem>,
    next_id: u64,
    a: Option<u64>,
    b: Option<u64>,
    /// The item Remove acts on.
    selected: Option<u64>,
    adding: bool,
    draft: String,
    recent: Vec<RecentTraffic>,
    recent_loaded: bool,
    recent_error: Option<String>,
    loading_exchange: bool,
    /// The diff of A and B, and the line rows the text modes lay side by side.
    computed: Option<ComputedDiff>,
    /// The line diff in order (Unified), and its rows paired up (Side by side).
    lines: Rc<[DiffLine]>,
    rows: Rc<[SideBySideRow]>,
    /// What marks each of the first lines and rows drawn, in the chosen mode.
    line_marks: Rc<[LineMark]>,
    row_marks: Rc<[(LineMark, LineMark)]>,
    /// The item list's share of the body, beside the diff (over it when the pane is narrow).
    split: ui::SplitState,
    /// Regular expressions, one per line, whose matches the text diffs ignore.
    masks_text: String,
    masks: DiffMasks,
    masks_error: Option<String>,
    /// The first row of each run of differences, in the shown layout, and the one last moved to.
    hunks: Rc<[usize]>,
    hunk: Option<usize>,
    /// A workspace file's path to add, and whether it is being read.
    file_path: String,
    loading_file: bool,
}

impl Default for State {
    fn default() -> Self {
        let mut s = Self {
            mode: DiffMode::Lines,
            layout: LineLayout::SideBySide,
            ignore_whitespace: false,
            open: None,
            items: Vec::new(),
            next_id: 1,
            a: None,
            b: None,
            selected: None,
            adding: false,
            draft: String::new(),
            recent: Vec::new(),
            recent_loaded: false,
            recent_error: None,
            loading_exchange: false,
            computed: None,
            lines: Rc::from([]),
            rows: Rc::from([]),
            line_marks: Rc::from([]),
            row_marks: Rc::from([]),
            split: ui::SplitState::default(),
            masks_text: String::new(),
            masks: DiffMasks::default(),
            masks_error: None,
            hunks: Rc::from([]),
            hunk: None,
            file_path: String::new(),
            loading_file: false,
        };
        s.add_from(Origin::Example, "", DEFAULT_LEFT.to_string());
        s.add_from(Origin::Example, "", DEFAULT_RIGHT.to_string());
        s
    }
}

impl State {
    fn item(&self, id: Option<u64>) -> Option<&ComparerItem> {
        let id = id?;
        self.items.iter().find(|i| i.id == id)
    }

    /// Add `text` as a new item. It fills A, then B; once both are taken, B moves to A and
    /// the new item becomes B, so the newest two are compared.
    fn add(&mut self, source: &str, text: String) -> u64 {
        self.add_from(Origin::Given, source, text)
    }

    fn add_from(&mut self, origin: Origin, source: &str, text: String) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.items.push(ComparerItem {
            id,
            origin,
            source: source.to_string(),
            text,
        });
        match (self.a, self.b) {
            (None, _) => self.a = Some(id),
            (Some(_), None) => self.b = Some(id),
            (Some(_), Some(b)) => {
                self.a = Some(b);
                self.b = Some(id);
            }
        }
        self.selected = Some(id);
        self.recompute();
        id
    }

    fn remove(&mut self, id: u64) {
        self.items.retain(|i| i.id != id);
        for slot in [&mut self.a, &mut self.b, &mut self.selected] {
            if *slot == Some(id) {
                *slot = None;
            }
        }
        self.recompute();
    }

    fn clear(&mut self) {
        self.items.clear();
        self.a = None;
        self.b = None;
        self.selected = None;
        self.recompute();
    }

    /// Mark `id` as A (`b` false) or B. An item is never both: taking the other's mark swaps.
    fn mark(&mut self, id: u64, b: bool) {
        let (this, other) = if b {
            (&mut self.b, &mut self.a)
        } else {
            (&mut self.a, &mut self.b)
        };
        if *other == Some(id) {
            *other = *this;
        }
        *this = Some(id);
        self.recompute();
    }

    fn swap(&mut self) {
        std::mem::swap(&mut self.a, &mut self.b);
        self.recompute();
    }

    fn recompute(&mut self) {
        self.hunk = None;
        let pair = self.item(self.a).zip(self.item(self.b));
        let Some((a, b)) = pair else {
            self.computed = None;
            self.lines = Rc::from([]);
            self.rows = Rc::from([]);
            self.line_marks = Rc::from([]);
            self.row_marks = Rc::from([]);
            self.hunks = Rc::from([]);
            return;
        };
        let (lines, rows): (Rc<[DiffLine]>, Rc<[SideBySideRow]>) = if self.mode == DiffMode::Bytes {
            (Rc::from([]), Rc::from([]))
        } else {
            let diff =
                compute_text_diff_masked(&a.text, &b.text, self.ignore_whitespace, &self.masks);
            let rows = Rc::from(build_side_by_side_rows(&diff.lines));
            (Rc::from(diff.lines), rows)
        };
        let computed = compute_diff(
            self.mode,
            &a.text,
            &b.text,
            self.ignore_whitespace,
            &self.masks,
        );
        if self.mode == DiffMode::Bytes {
            self.line_marks = Rc::from([]);
            self.row_marks = Rc::from([]);
        } else {
            let (mode, ws) = (self.mode, self.ignore_whitespace);
            self.line_marks = line_marks(mode, &lines, ws, &self.masks).into();
            self.row_marks = row_marks(mode, &rows, ws, &self.masks).into();
        }
        self.lines = lines;
        self.rows = rows;
        self.computed = Some(computed);
        self.find_hunks();
    }

    /// Where each run of differences starts in the shown layout (the rows drawn only).
    fn find_hunks(&mut self) {
        let changed: Vec<bool> = match self.layout {
            LineLayout::Unified => self.lines.iter().map(|l| l.op != DiffOp::Equal).collect(),
            LineLayout::SideBySide => self
                .rows
                .iter()
                .map(|r| r.left_kind != SideCellKind::Equal || r.right_kind != SideCellKind::Equal)
                .collect(),
        };
        self.hunks = hunk_starts(&changed, MAX_RENDERED_DIFF_LINES).into();
        self.hunk = None;
    }

    /// Read the masks field; a bad pattern keeps the masks in force and says why.
    fn set_masks(&mut self, text: String) {
        let lines: Vec<&str> = text.lines().collect();
        match DiffMasks::compile(&lines) {
            Ok(masks) => {
                self.masks = masks;
                self.masks_error = None;
                self.recompute();
            }
            Err(e) => self.masks_error = Some(e),
        }
        self.masks_text = text;
    }

    fn masks_count(&self) -> usize {
        self.masks_text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
    }
}

impl LineMark {
    /// Whether the line's row is tinted whole.
    fn is_whole(&self) -> bool {
        matches!(self, Self::Whole | Self::TooLong)
    }
}

/// The words of `left` and `right` that differ, as byte ranges of each side's text in the word
/// diff (the left's equal words stand for the right's), and those texts.
fn word_marks(
    left: &str,
    right: &str,
    ignore_whitespace: bool,
    masks: &DiffMasks,
) -> (LineMark, LineMark) {
    let diff = compute_word_diff_masked(left, right, ignore_whitespace, masks);
    if diff.truncated {
        // The spans stop at the cut: the lines are shown from the originals, whole.
        return (LineMark::TooLong, LineMark::TooLong);
    }
    let (mut l, mut r) = (String::new(), String::new());
    let (mut lr, mut rr): (Vec<Range<usize>>, Vec<Range<usize>>) = (Vec::new(), Vec::new());
    let grow = |text: &mut String, ranges: &mut Vec<Range<usize>>, piece: &str, marked: bool| {
        let start = text.len();
        text.push_str(piece);
        if !marked {
            return;
        }
        match ranges.last_mut() {
            Some(last) if last.end == start => last.end = text.len(),
            _ => ranges.push(start..text.len()),
        }
    };
    for s in &diff.spans {
        match s.op {
            DiffOp::Equal => {
                grow(&mut l, &mut lr, &s.text, false);
                grow(&mut r, &mut rr, &s.text, false);
            }
            DiffOp::Removed => grow(&mut l, &mut lr, &s.text, true),
            DiffOp::Added => grow(&mut r, &mut rr, &s.text, true),
        }
    }
    (
        LineMark::Words {
            text: l,
            ranges: lr,
        },
        LineMark::Words {
            text: r,
            ranges: rr,
        },
    )
}

/// The marks of a changed line pair (`left` removed, `right` added), or of a line with no partner
/// on the other side: Lines marks each whole; Words marks the words that differ, and a line with
/// no partner is all changed words.
fn mark_pair(
    mode: DiffMode,
    left: Option<&str>,
    right: Option<&str>,
    ignore_whitespace: bool,
    masks: &DiffMasks,
) -> (LineMark, LineMark) {
    let lone = |text: &str| match mode {
        DiffMode::Words if !text.trim().is_empty() => LineMark::Words {
            text: text.to_string(),
            ranges: std::iter::once(0..text.len()).collect(),
        },
        _ => LineMark::Whole,
    };
    match (left, right) {
        (Some(l), Some(r)) if mode == DiffMode::Words => word_marks(l, r, ignore_whitespace, masks),
        (Some(l), Some(_)) => (lone(l), LineMark::Whole),
        (Some(l), None) => (lone(l), LineMark::None),
        (None, Some(r)) => (LineMark::None, lone(r)),
        (None, None) => (LineMark::None, LineMark::None),
    }
}

/// What marks each of the first [`MAX_RENDERED_DIFF_LINES`] lines of a line diff in order: a
/// run of removed lines pairs with the run of added lines after it, the n-th with the n-th.
pub fn line_marks(
    mode: DiffMode,
    lines: &[DiffLine],
    ignore_whitespace: bool,
    masks: &DiffMasks,
) -> Vec<LineMark> {
    let shown = lines.len().min(MAX_RENDERED_DIFF_LINES);
    let mut marks = vec![LineMark::None; shown];
    let mut at = 0;
    while at < lines.len() {
        if lines[at].op == DiffOp::Equal {
            at += 1;
            continue;
        }
        let end = lines[at..]
            .iter()
            .position(|l| l.op == DiffOp::Equal)
            .map_or(lines.len(), |p| at + p);
        let of = |op| (at..end).filter(move |&i| lines[i].op == op);
        let (removed, added): (Vec<usize>, Vec<usize>) =
            (of(DiffOp::Removed).collect(), of(DiffOp::Added).collect());
        for n in 0..removed.len().max(added.len()) {
            let (l, r) = (removed.get(n).copied(), added.get(n).copied());
            if l.is_none_or(|i| i >= shown) && r.is_none_or(|i| i >= shown) {
                continue;
            }
            let (lm, rm) = mark_pair(
                mode,
                l.map(|i| lines[i].text.as_str()),
                r.map(|i| lines[i].text.as_str()),
                ignore_whitespace,
                masks,
            );
            if let Some(i) = l.filter(|&i| i < shown) {
                marks[i] = lm;
            }
            if let Some(i) = r.filter(|&i| i < shown) {
                marks[i] = rm;
            }
        }
        at = end;
    }
    marks
}

/// What marks each side of the first [`MAX_RENDERED_DIFF_LINES`] rows of Side by side.
pub fn row_marks(
    mode: DiffMode,
    rows: &[SideBySideRow],
    ignore_whitespace: bool,
    masks: &DiffMasks,
) -> Vec<(LineMark, LineMark)> {
    rows.iter()
        .take(MAX_RENDERED_DIFF_LINES)
        .map(|r| {
            fn side<'a>(kind: &SideCellKind, text: &'a str) -> Option<&'a str> {
                (*kind != SideCellKind::Equal && *kind != SideCellKind::Empty).then_some(text)
            }
            mark_pair(
                mode,
                side(&r.left_kind, &r.left_text),
                side(&r.right_kind, &r.right_text),
                ignore_whitespace,
                masks,
            )
        })
        .collect()
}

/// The index of the first `true` of each run in `changed`, below `limit`.
pub fn hunk_starts(changed: &[bool], limit: usize) -> Vec<usize> {
    changed
        .iter()
        .take(limit)
        .enumerate()
        .filter(|&(i, &c)| c && (i == 0 || !changed[i - 1]))
        .map(|(i, _)| i)
        .collect()
}

/// The difference after (`forward`) or before the one at `at`, wrapping round.
pub fn step_hunk(count: usize, at: Option<usize>, forward: bool) -> Option<usize> {
    if count == 0 {
        return None;
    }
    Some(match (at, forward) {
        (None, true) => 0,
        (None, false) => count - 1,
        (Some(i), true) => (i + 1) % count,
        (Some(i), false) => (i + count - 1) % count,
    })
}

pub fn opened(app: &mut App, _act: &mut Act) {
    refresh_recent_traffic(app);
}

// ---- Pure computation helpers -------------------------------------------------------------

/// The diff of `left` and `right` in `mode`; `masks` apply to Words and Lines.
pub fn compute_diff(
    mode: DiffMode,
    left: &str,
    right: &str,
    ignore_whitespace: bool,
    masks: &DiffMasks,
) -> ComputedDiff {
    match mode {
        DiffMode::Words => ComputedDiff::Words(compute_word_diff_masked(
            left,
            right,
            ignore_whitespace,
            masks,
        )),
        DiffMode::Lines => ComputedDiff::Lines(compute_text_diff_masked(
            left,
            right,
            ignore_whitespace,
            masks,
        )),
        DiffMode::Bytes => {
            ComputedDiff::Bytes(compute_byte_diff(left.as_bytes(), right.as_bytes()))
        }
    }
}

pub fn build_side_by_side_rows(lines: &[DiffLine]) -> Vec<SideBySideRow> {
    let mut rows = Vec::with_capacity(lines.len());
    let mut removed_buf: Vec<&DiffLine> = Vec::new();
    let mut added_buf: Vec<&DiffLine> = Vec::new();

    let flush_hunk = |rows: &mut Vec<SideBySideRow>,
                      removed: &mut Vec<&DiffLine>,
                      added: &mut Vec<&DiffLine>| {
        let count = removed.len().max(added.len());
        for i in 0..count {
            let rem = removed.get(i).copied();
            let add = added.get(i).copied();
            rows.push(SideBySideRow {
                left_line: rem.and_then(|l| l.left_line),
                left_text: rem.map_or_else(String::new, |l| l.text.clone()),
                left_kind: if rem.is_some() {
                    SideCellKind::Removed
                } else {
                    SideCellKind::Empty
                },
                right_line: add.and_then(|l| l.right_line),
                right_text: add.map_or_else(String::new, |l| l.text.clone()),
                right_kind: if add.is_some() {
                    SideCellKind::Added
                } else {
                    SideCellKind::Empty
                },
            });
        }
        removed.clear();
        added.clear();
    };

    for ln in lines {
        match ln.op {
            DiffOp::Equal => {
                flush_hunk(&mut rows, &mut removed_buf, &mut added_buf);
                rows.push(SideBySideRow {
                    left_line: ln.left_line,
                    left_text: ln.text.clone(),
                    left_kind: SideCellKind::Equal,
                    right_line: ln.right_line,
                    right_text: ln.text.clone(),
                    right_kind: SideCellKind::Equal,
                });
            }
            DiffOp::Removed => removed_buf.push(ln),
            DiffOp::Added => added_buf.push(ln),
        }
    }
    flush_hunk(&mut rows, &mut removed_buf, &mut added_buf);
    rows
}

pub fn summarize_diff(diff: &ComputedDiff) -> DiffSummary {
    match diff {
        ComputedDiff::Lines(d) => {
            let rows = build_side_by_side_rows(&d.lines);
            let changed = rows
                .iter()
                .filter(|r| {
                    r.left_kind == SideCellKind::Removed && r.right_kind == SideCellKind::Added
                })
                .count();
            DiffSummary {
                added: d.added_lines,
                removed: d.removed_lines,
                changed,
                unchanged: d.equal_lines,
                left_bytes: d.left_bytes,
                right_bytes: d.right_bytes,
                unit: "lines",
                truncated: d.truncated,
                coarse: false,
            }
        }
        ComputedDiff::Words(d) => {
            let mut changed = 0usize;
            let mut rem_run = 0usize;
            let mut add_run = 0usize;
            for sp in &d.spans {
                match sp.op {
                    DiffOp::Equal => {
                        changed += rem_run.min(add_run);
                        rem_run = 0;
                        add_run = 0;
                    }
                    DiffOp::Removed => rem_run += 1,
                    DiffOp::Added => add_run += 1,
                }
            }
            changed += rem_run.min(add_run);
            DiffSummary {
                added: d.added_words,
                removed: d.removed_words,
                changed,
                unchanged: d.equal_words,
                left_bytes: d.left_bytes,
                right_bytes: d.right_bytes,
                unit: "words",
                truncated: d.truncated,
                coarse: d.coarse,
            }
        }
        ComputedDiff::Bytes(d) => {
            // Bytes replaced: in each hunk between equal runs, the removed bytes that added
            // bytes stand in for (as lines and words pair a removal with an addition).
            let mut changed = 0usize;
            let mut rem_run = 0usize;
            let mut add_run = 0usize;
            for r in &d.ranges {
                match r.op {
                    DiffOp::Equal => {
                        changed += rem_run.min(add_run);
                        rem_run = 0;
                        add_run = 0;
                    }
                    DiffOp::Removed => rem_run += r.len,
                    DiffOp::Added => add_run += r.len,
                }
            }
            changed += rem_run.min(add_run);
            DiffSummary {
                added: d.added_bytes,
                removed: d.removed_bytes,
                changed,
                unchanged: d.equal_bytes,
                left_bytes: d.left_len,
                right_bytes: d.right_len,
                unit: "bytes",
                truncated: d.truncated,
                coarse: d.coarse,
            }
        }
    }
}

pub fn byte_change_masks(
    diff: &ByteDiffResult,
    left_len: usize,
    right_len: usize,
) -> (Vec<bool>, Vec<bool>) {
    let mut left = vec![false; left_len];
    let mut right = vec![false; right_len];
    for r in &diff.ranges {
        match r.op {
            DiffOp::Removed => {
                let end = r.left_offset.saturating_add(r.len).min(left_len);
                if r.left_offset < end {
                    left[r.left_offset..end].fill(true);
                }
            }
            DiffOp::Added => {
                let end = r.right_offset.saturating_add(r.len).min(right_len);
                if r.right_offset < end {
                    right[r.right_offset..end].fill(true);
                }
            }
            DiffOp::Equal => {}
        }
    }
    (left, right)
}

fn byte_hex(b: u8) -> String {
    let mut s = String::with_capacity(3);
    s.push(char::from(HEX_DIGITS[usize::from(b >> 4)]));
    s.push(char::from(HEX_DIGITS[usize::from(b & 0x0f)]));
    s.push(' ');
    s
}

/// An item's first line, as the list shows it.
fn first_line(text: &str) -> &str {
    text.lines().find(|l| !l.trim().is_empty()).unwrap_or("")
}

// ---- Actions ------------------------------------------------------------------------------

/// Load one part of `msg` into this tool and show it (`panes::message::send`): the part's text
/// becomes a new item, marked as the A or B it fills.
pub fn receive(app: &mut App, act: &mut Act, msg: &Message, part: Part) {
    let (text, what) = match part {
        Part::Request => (msg.request.clone(), "request"),
        Part::Response => (msg.response.clone().unwrap_or_default(), "response"),
    };
    let source = if msg.source.is_empty() {
        what.to_string()
    } else {
        format!("{} {what}", msg.source)
    };
    app.comparer.add(&source, text);
    app.open_pane(act, Pane::Comparer);
}

fn refresh_recent_traffic(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
    app.comparer.recent_error = None;
    let fut = host.query_traffic(
        TrafficQueryFilter::default(),
        false,
        TrafficSort::default(),
        TrafficPage {
            offset: 0,
            limit: MAX_RECENT_TRAFFIC,
        },
    );
    app.spawn(fut, |app, _, result| {
        app.comparer.recent_loaded = true;
        match result {
            Ok(res) => {
                app.comparer.recent = res
                    .rows
                    .into_iter()
                    .map(|r| {
                        let rec = r.record;
                        let short_path: String = rec.path.chars().take(36).collect();
                        RecentTraffic {
                            id: rec.id,
                            answered: rec.status_code != 0,
                            label: if rec.status_code == 0 {
                                format!("#{} {} {short_path}", rec.id, rec.method)
                            } else {
                                format!(
                                    "#{} {} {short_path} ({})",
                                    rec.id, rec.method, rec.status_code
                                )
                            },
                        }
                    })
                    .collect();
            }
            Err(err) => {
                app.comparer.recent_error = Some(err.to_string());
                app.read_failed();
            }
        }
    });
}

fn add_exchange(app: &mut App, index: usize) {
    app.comparer.open = None;
    let Some(entry) = app.comparer.recent.get(index) else {
        return;
    };
    let id = entry.id;
    let Some(host) = app.host.clone() else {
        return;
    };
    app.comparer.loading_exchange = true;
    app.spawn(host.traffic_detail(id), move |app, _, result| {
        app.comparer.loading_exchange = false;
        match result {
            Ok(detail) => {
                let (payload, what) = if detail.response_text.is_empty() {
                    (detail.request_text, "request")
                } else {
                    (detail.response_text, "response")
                };
                app.comparer.add(&format!("#{id} {what}"), payload);
                app.comparer.adding = false;
            }
            Err(err) => app.toast(
                Tone::Danger,
                app.format("comparer.toast.not_loaded", &[("id", &id), ("error", &err)]),
            ),
        }
    });
}

fn add_draft(app: &mut App) {
    let c = &mut app.comparer;
    if c.draft.is_empty() {
        return;
    }
    let text = std::mem::take(&mut c.draft);
    c.add_from(Origin::Pasted, "", text);
    c.adding = false;
}

fn set_mode(app: &mut App, mode: DiffMode) {
    app.comparer.mode = mode;
    app.comparer.open = None;
    app.comparer.recompute();
}

fn set_layout(app: &mut App, layout: LineLayout) {
    app.comparer.layout = layout;
    app.comparer.open = None;
    app.comparer.find_hunks();
}

/// Scroll to the next (or previous) run of differences.
fn go_hunk(app: &mut App, act: &mut Act, forward: bool) {
    let c = &mut app.comparer;
    let Some(i) = step_hunk(c.hunks.len(), c.hunk, forward) else {
        return;
    };
    c.hunk = Some(i);
    let row = c.hunks[i];
    act.scroll_into_view(match c.layout {
        LineLayout::Unified => format!("comparer-u-line-{row}"),
        LineLayout::SideBySide => format!("comparer-row-{row}"),
    });
}

/// Add the text of a workspace file (read through `WorkspaceRoot`) as an item.
fn add_file(app: &mut App) {
    let rel = app.comparer.file_path.trim().to_string();
    if rel.is_empty() || app.comparer.loading_file {
        return;
    }
    let Some(dir) = app.host.as_ref().map(|h| h.workspace_dir.clone()) else {
        return;
    };
    app.comparer.loading_file = true;
    let path = rel.clone();
    let read = async move {
        tokio::task::spawn_blocking(move || {
            crate::panes::notes::read_confined_workspace_file(&dir, &path)
        })
        .await
    };
    app.spawn(read, move |app, _, result| {
        app.comparer.loading_file = false;
        match result.map_err(|e| e.to_string()).and_then(|r| r) {
            Ok(Some(text)) => {
                app.comparer.add_from(Origin::File, &rel, text);
                app.comparer.file_path.clear();
                app.comparer.adding = false;
            }
            Ok(None) => app.toast(
                Tone::Danger,
                app.format("comparer.toast.no_file", &[("file", &rel)]),
            ),
            Err(e) => app.toast(
                Tone::Danger,
                app.format(
                    "comparer.toast.file_unread",
                    &[("file", &rel), ("error", &e)],
                ),
            ),
        }
    });
}

fn toggle_ignore_whitespace(app: &mut App) {
    app.comparer.ignore_whitespace = !app.comparer.ignore_whitespace;
    app.comparer.recompute();
}

fn remove_selected(app: &mut App) {
    if let Some(id) = app.comparer.selected {
        app.comparer.remove(id);
    }
}

// ---- Sizing helpers -----------------------------------------------------------------------

fn button_w(tk: &Tokens, label: &str, icon: bool) -> f32 {
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    ui::text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

fn segments_w(tk: &Tokens, labels: &[&str]) -> f32 {
    labels.iter().map(|l| button_w(tk, l, false)).sum::<f32>()
}

// ---- View ---------------------------------------------------------------------------------

/// The header's sub-tabs (`panes::subtabs`): Comparer is one view.
pub fn subtabs(_app: &App) -> Vec<ui::SubTab> {
    Vec::new()
}

/// The header's sub-tab at `index` was chosen.
pub fn select_section(_app: &mut App, _index: usize) {}

/// The island header's tools: what the diff compares by, Add, Masks, Swap, Remove and More.
/// The diff runs as items change, so there is nothing to start.
pub fn header_actions(app: &App, cx: &Cx) -> ui::HeaderTools<App> {
    let tk = Tokens::of(cx.theme());
    let c = &app.comparer;
    let size = Size::of(app.pane_width(cx, Pane::Comparer));
    let adding = c.adding;
    let add_name = cx.text("comparer.add_item");
    let add = ui::chrome_button("comparer-add", add_name, Builtin::Plus)
        .selected(adding)
        .on_press(move |s: &mut App, _| {
            s.comparer.adding = !adding;
            s.comparer.open = None;
        })
        .build(cx)
        .tooltip(add_name)
        .children(adding.then(|| add_panel(app, cx)));
    let mut bar = ui::header_tools("comparer-toolbar");
    if !c.items.is_empty() {
        let mode_idx = match c.mode {
            DiffMode::Words => 0,
            DiffMode::Lines => 1,
            DiffMode::Bytes => 2,
        };
        let modes = MODES.map(|key| cx.text(key));
        let mode = ui::segmented("comparer-mode", cx.text("comparer.compare_by"), modes)
            .chrome()
            .selected(Some(mode_idx))
            .on_select(|s: &mut App, _, i| {
                set_mode(
                    s,
                    match i {
                        0 => DiffMode::Words,
                        2 => DiffMode::Bytes,
                        _ => DiffMode::Lines,
                    },
                );
            })
            .fold(size, c.open == Some(Open::Mode), |s: &mut App, open| {
                s.comparer.open = open.then_some(Open::Mode);
            })
            .build(cx);
        let mode_w = if size == Size::Compact {
            button_w(&tk, modes[mode_idx], true)
        } else {
            segments_w(&tk, &modes)
        };
        bar = bar.control(mode, mode_w);
    }
    bar = bar.control(add, tk.control_h);
    // Bytes has its own hex layout; the masks are for the text modes.
    if c.mode != DiffMode::Bytes && !c.items.is_empty() {
        let open = c.open == Some(Open::Masks);
        let masks = ui::chrome_button(MASKS_KEY, cx.text("comparer.masks"), Builtin::Sliders)
            .selected(open || c.masks_count() > 0)
            .expanded(open)
            .on_press(move |s: &mut App, _| s.comparer.open = (!open).then_some(Open::Masks))
            .build(cx)
            .tooltip(cx.text("comparer.masks.tip"))
            .children(open.then(|| masks_panel(app, cx)));
        bar = bar.control(masks, tk.control_h);
    }
    if c.items.is_empty() {
        return bar.more(
            MenuOption::new(cx.text("comparer.refresh"))
                .icon(Builtin::Refresh)
                .on_press(|s: &mut App, _| s.refreshing(refresh_recent_traffic)),
        );
    }
    bar.tool(
        "comparer-swap",
        cx.text("comparer.swap"),
        Builtin::ArrowUpDown,
        c.a.is_none() && c.b.is_none(),
        |s: &mut App, _| s.comparer.swap(),
    )
    .tool(
        "comparer-remove",
        cx.text("comparer.remove_item"),
        Builtin::Trash,
        c.selected.is_none(),
        |s: &mut App, _| remove_selected(s),
    )
    .more(
        MenuOption::new(cx.text("comparer.ignore_whitespace"))
            .checked(c.ignore_whitespace)
            .disabled(c.mode == DiffMode::Bytes)
            .on_press(|s: &mut App, _| toggle_ignore_whitespace(s)),
    )
    .more(
        MenuOption::new(cx.text("comparer.refresh"))
            .icon(Builtin::Refresh)
            .on_press(|s: &mut App, _| s.refreshing(refresh_recent_traffic)),
    )
    .more(
        MenuOption::new(cx.text("comparer.clear_all"))
            .icon(Builtin::Trash)
            .disabled(c.items.is_empty())
            .on_press(|s: &mut App, _| s.comparer.clear()),
    )
}

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let width = app.pane_width(cx, Pane::Comparer);
    let c = &app.comparer;

    let body = if c.items.is_empty() && !c.loading_exchange {
        ui::empty_state(
            cx,
            "comparer-empty",
            cx.text("comparer.empty"),
            Some(cx.text("comparer.empty_help")),
            None,
        )
    } else {
        // The item list beside the diff; over it when the pane is narrow.
        let split = ui::split(
            "comparer-split",
            cx.text("comparer.resize"),
            &c.split,
            app.body_box(cx, Pane::Comparer),
        );
        let split = if width < LIST_W + RESULT_MIN_W {
            split
                .axis(ui::Axis::Vertical)
                .initial_px(LIST_H)
                .min(96.0, 160.0)
                .max_first(360.0)
        } else {
            split.initial_px(LIST_W).min(220.0, 320.0).max_first(560.0)
        }
        .bounds(0.05, 0.95);
        let layout = split.layout();
        split
            .build(
                cx,
                inputs_part(app, cx, layout.first.0),
                diff_region(app, cx, layout.second.0),
                |s| &mut s.comparer.split,
            )
            .w_full()
            .grow(1.0)
            .h(0.0)
    };

    col()
        .key("comparer-pane")
        .w_full()
        .h_full()
        .shortcuts(
            Shortcuts::new()
                .bind("f3", "comparer-next-change", |s: &mut App, a| {
                    go_hunk(s, a, true);
                })
                .bind("shift+f3", "comparer-previous-change", |s: &mut App, a| {
                    go_hunk(s, a, false);
                }),
        )
        .child(body)
}

/// The masks: one regular expression per line; what they match is the same on both sides.
fn masks_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let c = &app.comparer;
    let mut panel = ui::popover_panel("comparer-masks-panel", MASKS_KEY, cx.text("comparer.masks"))
        .width(MASKS_W)
        .child(form::stacked(
            cx,
            "comparer-masks-field",
            cx.text("comparer.masks.label"),
            cx.text("comparer.masks.help"),
            ui::text_area(
                "comparer-masks-input",
                cx.text("comparer.masks"),
                &c.masks_text,
            )
            .placeholder("^Date: .*$\ncsrf_token=\\w+")
            .mono()
            .height(120.0)
            .on_change(|s: &mut App, _, v: String| s.comparer.set_masks(v))
            .build(cx),
        ));
    if let Some(e) = &c.masks_error {
        panel = panel.child(form::error(t, "comparer-masks-error", e).w_full());
    }
    panel
        .on_reset(!c.masks_text.is_empty(), |s: &mut App, _| {
            s.comparer.set_masks(String::new());
        })
        .on_close(|s: &mut App, _| s.comparer.open = None)
        .build(cx)
}

/// The Add panel: paste a text, pick a recent exchange, or read a workspace file.
fn add_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let c = &app.comparer;

    let paste = form::field(
        cx,
        "comparer-add-text-field",
        cx.text("comparer.text"),
        ui::text_area(
            "comparer-add-text",
            cx.text("comparer.text_to_add"),
            &c.draft,
        )
        .placeholder(cx.text("comparer.paste"))
        .mono()
        .height(120.0)
        .on_change(|s: &mut App, _, v: String| s.comparer.draft = v)
        .build(cx),
    );
    let add_text = row().w_full().child(el().grow(1.0)).child(
        ui::button(
            cx,
            "comparer-add-text-save",
            cx.text("comparer.add_text"),
            Kind::Quiet,
        )
        .disabled(c.draft.is_empty())
        .on_press(|s: &mut App, _| add_draft(s))
        .build(cx),
    );

    let recent: El<App> = if let Some(err) = &c.recent_error {
        row()
            .key("comparer-add-recent-error")
            .w_full()
            .gap(tk.gap)
            .align(Align::Center)
            .child(
                ui::text::label(t, cx.format("comparer.recent_failed", &[("error", err)]))
                    .color(t.colors.danger)
                    .w(0.0)
                    .grow(1.0),
            )
            .child(
                ui::button(
                    cx,
                    "comparer-add-recent-retry",
                    cx.text("ui.retry"),
                    Kind::Quiet,
                )
                .on_press(|s: &mut App, _| refresh_recent_traffic(s))
                .build(cx),
            )
    } else if !c.recent_loaded && app.host.is_some() {
        ui::text::label(t, cx.text("comparer.recent_loading")).color(t.colors.text_muted)
    } else if c.recent.is_empty() {
        ui::text::label(t, cx.text("comparer.recent_empty")).color(t.colors.text_muted)
    } else {
        // Pressing an exchange adds it: a list, not a select, since nothing stays chosen.
        let mut list = col()
            .key("comparer-add-recent")
            .w_full()
            .max_h(RECENT_MAX_H)
            .fade_scroll_y(cx, "comparer-add-recent-scroll", ui::Surface::Raised);
        for (i, r) in c.recent.iter().enumerate() {
            let label = if r.answered {
                r.label.clone()
            } else {
                cx.format("comparer.no_response", &[("exchange", &r.label)])
            };
            list = list.child(
                row()
                    .key(format!("comparer-add-recent-{i}"))
                    .role(Role::Button)
                    .label(cx.format("comparer.add_exchange", &[("exchange", &label)]))
                    .w_full()
                    .h(tk.row_h)
                    .align(Align::Center)
                    .radius(t.radii.small)
                    .hover_fill(ui::color::hover(t))
                    .cursor(Cursor::Pointer)
                    .on_press(move |s: &mut App| add_exchange(s, i))
                    .child(
                        ui::text::data(t, label.clone())
                            .max_lines(1)
                            .tooltip(label)
                            .w(0.0)
                            .min_w(0.0)
                            .grow(1.0),
                    ),
            );
        }
        list
    };
    let recent = form::field(
        cx,
        "comparer-add-recent-field",
        cx.text("comparer.recent"),
        recent,
    );
    let file = form::field(
        cx,
        "comparer-add-file-field",
        cx.text("comparer.file"),
        ui::controls(
            cx,
            [
                ui::field(
                    cx,
                    "comparer-add-file",
                    cx.text("comparer.file_path"),
                    c.file_path.clone(),
                )
                .placeholder("responses/admin.txt")
                .disabled(app.host.is_none())
                .on_change(|s: &mut App, _, v| s.comparer.file_path = v)
                .on_submit(|s: &mut App, _| add_file(s))
                .build(cx)
                .w(240.0),
                ui::button(
                    cx,
                    "comparer-add-file-load",
                    cx.text("comparer.load"),
                    Kind::Quiet,
                )
                .loading(c.loading_file)
                .disabled(c.file_path.trim().is_empty() || app.host.is_none())
                .on_press(|s: &mut App, _| add_file(s))
                .build(cx),
            ],
        ),
    );

    ui::popover_panel("comparer-add-panel", "comparer-add", cx.text("ui.add"))
        .width(ADD_PANEL_W)
        .child(paste)
        .child(add_text)
        .child(recent)
        .child(file)
        .on_close(|s: &mut App, _| {
            s.comparer.adding = false;
            s.comparer.open = None;
        })
        .build(cx)
}

/// The inputs part: the items, one row each with its A and B marks, length, source and first
/// line. Pick which is A and which is B; the result part compares them.
fn inputs_part(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let ink = grid::Ink::under_strip(t, ui::Surface::Island);
    let c = &app.comparer;
    // The first mark column holds the region's inset before its glyph.
    let cols = [
        grid::Col::text("A", ink.inset + MARK_W + ink.pad),
        grid::Col::text("B", MARK_W + 2.0 * ink.pad),
        grid::Col::num(cx.text("comparer.length"), 64.0).drops(2),
        grid::Col::text(cx.text("comparer.source"), 120.0).drops(1),
        grid::Col::fill(cx.text("comparer.data"), 96.0),
    ];
    let table = grid::Table::new(&ink, &cols).fit((width - 2.0 * tk.inset).max(0.0));

    let mut rows = Vec::with_capacity(c.items.len() + 1);
    for (n, item) in c.items.iter().enumerate() {
        let id = item.id;
        let mark = |b: bool, on: bool| {
            let letter = if b { "B" } else { "A" };
            let name = cx.format("comparer.use_as", &[("n", &(n + 1)), ("letter", &letter)]);
            Some(
                row()
                    .key(format!(
                        "comparer-item-{id}-{}",
                        letter.to_ascii_lowercase()
                    ))
                    .role(Role::Button)
                    .label(name.clone())
                    .selected(on)
                    .w(MARK_W)
                    .h(tk.control_h)
                    .align(Align::Center)
                    .cursor(Cursor::Pointer)
                    .tooltip(name)
                    .on_press(move |s: &mut App| s.comparer.mark(id, b))
                    .child(
                        grid::data(&ink, if on { letter } else { "" }, t.colors.accent)
                            .a11y_hidden(true),
                    ),
            )
        };
        let line = first_line(&item.text);
        let source = item.shown_source(cx.strings());
        let cells = [
            mark(false, c.a == Some(id)),
            mark(true, c.b == Some(id)),
            Some(
                grid::data(&ink, item.text.len().to_string(), ink.muted)
                    .text_align(weft::TextAlign::End),
            ),
            Some(grid::data(&ink, source.clone(), ink.muted).tooltip(source)),
            Some(grid::data(&ink, line, ink.body).tooltip(line)),
        ];
        rows.push(
            table
                .row(c.selected == Some(id), cells)
                .key(format!("comparer-item-{id}"))
                .cursor(Cursor::Pointer)
                .on_press(move |s: &mut App| s.comparer.selected = Some(id)),
        );
    }
    if c.loading_exchange {
        rows.push(
            row()
                .key("comparer-items-loading")
                .w_full()
                .h(ink.row_h)
                .pad_xy(tk.inset, 0.0)
                .align(Align::Center)
                .child(
                    ui::text::label(t, cx.text("comparer.loading_exchange"))
                        .color(t.colors.text_muted),
                ),
        );
    }

    ui::part("comparer-inputs")
        .bar(table.strip(t, "comparer-inputs-strip"))
        .body([table.body(
            cx,
            "comparer-items",
            "comparer-items-scroll",
            rows,
            Some(cx.plural(
                "comparer.items",
                c.items.len() as f64,
                &[("n", &c.items.len())],
            )),
        )])
        .build(t)
}

/// What the result's strip counts: the runs of differences (Bytes: the changed byte ranges), and
/// which one the next/previous buttons are at.
fn changes_words(words: &Strings, c: &State, computed: &ComputedDiff) -> String {
    let none = || words.get("comparer.no_changes").to_string();
    let count = |n: usize| words.plural("comparer.changes", n as f64, &[("n", &n)]);
    if let ComputedDiff::Bytes(d) = computed {
        let runs = d.ranges.iter().filter(|r| r.op != DiffOp::Equal).count();
        return if runs == 0 { none() } else { count(runs) };
    }
    match (c.hunks.len(), c.hunk) {
        (0, _) => none(),
        (n, Some(at)) => words.format("comparer.change_of", &[("at", &(at + 1)), ("n", &n)]),
        (n, None) => count(n),
    }
}

/// The strip's note when Words mode showed lines whole because they are too long to diff by word.
fn too_long_note(words: &Strings, c: &State) -> Option<(String, Tone)> {
    let n = c
        .line_marks
        .iter()
        .filter(|m| **m == LineMark::TooLong)
        .count();
    (n > 0).then(|| {
        (
            words.plural("comparer.too_long", n as f64, &[("n", &n)]),
            Tone::Warning,
        )
    })
}

/// The result part: the changes between A and B, in the chosen mode and layout.
fn diff_region(app: &App, cx: &Cx, width: f32) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let c = &app.comparer;

    let (Some(a), Some(b), Some(computed)) = (c.item(c.a), c.item(c.b), c.computed.as_ref()) else {
        return ui::part("comparer-result")
            .title(cx.text("comparer.result"))
            .body([ui::empty_state(
                cx,
                "comparer-pick",
                cx.text("comparer.pick"),
                Some(cx.text("comparer.pick_help")),
                None,
            )])
            .build(t);
    };

    let summary = summarize_diff(computed);
    let index_of = |id: u64| c.items.iter().position(|i| i.id == id).map_or(0, |p| p + 1);
    let text_mode = c.mode != DiffMode::Bytes;
    let side_by_side = text_mode && c.layout == LineLayout::SideBySide;

    let mut actions = Vec::new();
    {
        let none = text_mode && c.hunks.is_empty();
        let step = |key: &str, label: &str, tip: &str, icon: Builtin, forward: bool| {
            ui::icon_button(cx, key, label, icon)
                .disabled(none || !text_mode)
                .on_press(move |s: &mut App, act| go_hunk(s, act, forward))
                .build(cx)
                .tooltip(if text_mode {
                    tip
                } else {
                    cx.text("comparer.step_needs_text")
                })
        };
        actions.push(step(
            "comparer-prev-diff",
            cx.text("comparer.previous"),
            cx.text("comparer.previous.tip"),
            Builtin::ArrowUp,
            false,
        ));
        actions.push(step(
            "comparer-next-diff",
            cx.text("comparer.next"),
            cx.text("comparer.next.tip"),
            Builtin::ArrowDown,
            true,
        ));
        if text_mode {
            actions.push(
                ui::segmented(
                    "comparer-layout",
                    cx.text("comparer.layout"),
                    LAYOUTS.map(|key| cx.text(key)),
                )
                .selected(Some(usize::from(c.layout == LineLayout::Unified)))
                .on_select(|s: &mut App, _, i| {
                    set_layout(
                        s,
                        if i == 0 {
                            LineLayout::SideBySide
                        } else {
                            LineLayout::Unified
                        },
                    );
                })
                .fold(
                    Size::of(width),
                    c.open == Some(Open::Layout),
                    |s: &mut App, open| s.comparer.open = open.then_some(Open::Layout),
                )
                .build(cx),
            );
        }
    }
    let strip = ui::part::title_strip(
        t,
        "comparer-result-strip",
        Some(cx.text("comparer.result")),
        Some(&changes_words(cx.strings(), c, computed)),
        too_long_note(cx.strings(), c),
        actions,
    );

    let legend_part = |sign: &str, color: Color, words: String| {
        row()
            .gap(space::XS)
            .align(Align::Center)
            .shrink(0.0)
            .child(ui::text::data(t, sign).color(color))
            .child(ui::text::label(t, words))
    };
    let intro = if side_by_side {
        el().grow(1.0)
    } else {
        let words = cx.format(
            "comparer.a_b",
            &[("a", &index_of(a.id)), ("b", &index_of(b.id))],
        );
        ui::text::label(t, words.clone())
            .tooltip(words)
            .color(t.colors.text_muted)
            .max_lines(1)
            .w(0.0)
            .grow(1.0)
            .min_w(0.0)
    };
    let legend = row()
        .key("comparer-legend")
        .w_full()
        .shrink(0.0)
        .h(grid::Ink::of(t).row_h)
        .pad_xy(tk.inset, 0.0)
        .gap(tk.block)
        .align(Align::Center)
        .child(intro)
        .child(legend_part(
            "-",
            t.colors.danger,
            cx.format(
                "comparer.removed",
                &[("n", &summary.removed.saturating_sub(summary.changed))],
            ),
        ))
        .child(legend_part(
            "+",
            t.colors.success,
            cx.format(
                "comparer.added",
                &[("n", &summary.added.saturating_sub(summary.changed))],
            ),
        ))
        .child(legend_part(
            "~",
            t.colors.warning,
            cx.format("comparer.changed", &[("n", &summary.changed)]),
        ))
        .child(
            ui::text::label(
                t,
                cx.plural(
                    match summary.unit {
                        "words" => "comparer.same_words",
                        "lines" => "comparer.same_lines",
                        _ => "comparer.same_bytes",
                    },
                    summary.unchanged as f64,
                    &[("n", &summary.unchanged)],
                ),
            )
            .color(t.colors.text_muted)
            .shrink(0.0),
        );

    let mut out = col()
        .key("comparer-diff-area")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(legend);

    if summary.coarse || summary.truncated {
        let mut msg = String::new();
        if summary.coarse {
            msg.push_str(cx.text("comparer.coarse"));
            msg.push(' ');
        }
        if summary.truncated {
            msg.push_str(cx.text("comparer.cut"));
        }
        out = out.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(
                    ui::text::label(t, msg.trim().to_string())
                        .key("comparer-notice")
                        .color(t.colors.warning)
                        .max_lines(3),
                ),
        );
    }

    if side_by_side {
        // The two sides under one head, in one scroll: they move together.
        let side = |letter: &str, item: &ComparerItem| {
            row().w(0.0).grow(1.0).min_w(0.0).pad_start(tk.inset).child(
                ui::text::label(
                    t,
                    cx.format(
                        "comparer.side",
                        &[
                            ("letter", &letter),
                            ("n", &index_of(item.id)),
                            ("source", &item.shown_source(cx.strings())),
                        ],
                    ),
                )
                .color(t.colors.text_muted)
                .max_lines(1),
            )
        };
        out = out.child(
            row()
                .key("comparer-sides")
                .w_full()
                .shrink(0.0)
                .h(grid::Ink::of(t).row_h)
                .align(Align::Center)
                .child(side("A", a))
                .child(ui::vdivider(t))
                .child(side("B", b)),
        );
    }

    let body = match computed {
        ComputedDiff::Bytes(diff) => {
            byte_rows(diff, a.text.as_bytes(), b.text.as_bytes(), width, cx)
        }
        _ => match c.layout {
            LineLayout::Unified => unified_rows(&c.lines, &c.line_marks, cx),
            LineLayout::SideBySide => line_rows(&c.rows, &c.row_marks, cx, "comparer"),
        },
    };
    ui::part("comparer-result")
        .bar(strip)
        .well(out.child(body))
        .build(t)
}

/// The fill that tints a changed line whole (Lines) and the one behind a changed word (Words).
fn tints(t: &weft::Theme, removed: bool) -> (Color, Color) {
    let base = if removed {
        t.colors.danger
    } else {
        t.colors.success
    };
    (base.with_alpha(0.14), base.with_alpha(0.28))
}

/// A line's words, the marked ones (Words) behind a tint. A line with no marks, or marked whole,
/// is plain words: its row carries the tint.
fn marked_line(cx: &Cx, text: &str, mark: &LineMark, word_tint: Color) -> El<App> {
    let LineMark::Words {
        text: shown,
        ranges,
    } = mark
    else {
        return mono_words(cx, text.to_string());
    };
    let t = cx.theme();
    let size = ui::text::data_size(t);
    let piece = |s: &str, marked: bool| {
        let sp = span(s.to_string())
            .mono()
            .size(size)
            .color(t.colors.text_body);
        if marked { sp.background(word_tint) } else { sp }
    };
    let mut spans: Vec<Span> = Vec::new();
    let mut at = 0;
    for r in ranges {
        if at < r.start {
            spans.push(piece(&shown[at..r.start], false));
        }
        spans.push(piece(&shown[r.clone()], true));
        at = r.end;
    }
    if at < shown.len() {
        spans.push(piece(&shown[at..], false));
    }
    rich(spans).wrap(true).break_words(true).selectable()
}

/// Text modes, Unified: the line diff in order, each line with its A and B numbers and a
/// +/- gutter.
fn unified_rows(lines: &[DiffLine], marks: &[LineMark], cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);

    let mut list = col()
        .key("comparer-diff")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "comparer-diff-scroll", ui::Surface::Well)
        .pad_xy(0.0, space::SM);

    let number = |n: Option<usize>| {
        ui::text::figure(t, n.map_or_else(String::new, |n| n.to_string()))
            .color(t.colors.text_muted)
            .text_align(weft::TextAlign::End)
            .w(36.0)
            .shrink(0.0)
    };
    let shown = lines.len().min(MAX_RENDERED_DIFF_LINES);
    for (idx, ln) in lines.iter().take(shown).enumerate() {
        let (sign, color, removed) = match ln.op {
            DiffOp::Removed => ("-", t.colors.danger, true),
            DiffOp::Added => ("+", t.colors.success, false),
            DiffOp::Equal => (" ", t.colors.text_muted, false),
        };
        let (line_tint, word_tint) = tints(t, removed);
        let mark = marks.get(idx).unwrap_or(&LineMark::None);
        let mut r = row()
            .key(format!("comparer-u-line-{idx}"))
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::XXS)
            .gap(space::SM)
            .align(Align::Start)
            .child(
                ui::text::data(t, sign)
                    .color(color)
                    .w(space::MD)
                    .shrink(0.0),
            )
            .child(number(ln.left_line))
            .child(number(ln.right_line))
            .child(marked_line(cx, &ln.text, mark, word_tint).w(0.0).grow(1.0));
        if mark.is_whole() {
            r = r.fill(line_tint);
        }
        list = list.child(r);
    }
    if lines.len() > shown {
        list = list.child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(ui::text::caption(
                    t,
                    cx.format(
                        "comparer.first_lines",
                        &[("shown", &shown), ("total", &lines.len())],
                    ),
                )),
        );
    }
    list
}

/// One side of a text row: its +/- gutter, line number and words.
fn side_cell(
    cx: &Cx,
    sign: &str,
    sign_color: weft::Color,
    line: Option<usize>,
    words: El<App>,
    fill: Option<weft::Color>,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut cell = row()
        .w(0.0)
        .grow(1.0)
        .pad_xy(tk.gap, space::XXS)
        .pad_start(tk.inset)
        .gap(space::SM)
        .align(Align::Start)
        .child(
            ui::text::data(t, sign)
                .color(sign_color)
                .w(space::MD)
                .shrink(0.0),
        )
        .child(
            ui::text::figure(t, line.map_or_else(String::new, |n| n.to_string()))
                .color(t.colors.text_muted)
                .w(36.0)
                .shrink(0.0),
        )
        .child(words.w(0.0).grow(1.0));
    if let Some(fill) = fill {
        cell = cell.fill(fill);
    }
    cell
}

fn mono_words(cx: &Cx, words: String) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    text(words)
        .family(Family::Mono)
        .font_size(ui::text::data_size(t))
        .line_height(tk.text.label.line)
        .color(t.colors.text_body)
        .wrap(true)
        .break_words(true)
        .selectable()
}

/// The rows of a side-by-side line diff and the marks of each side of them.
pub(crate) type SideBySide = (Rc<[SideBySideRow]>, Rc<[(LineMark, LineMark)]>);

/// The line diff of `left` and `right` laid side by side, with the marks [`line_rows`] draws:
/// what any pane that shows two texts compares builds once and keeps (the rows and marks of a
/// large diff are not made again on every frame).
pub(crate) fn side_by_side_of(left: &str, right: &str) -> SideBySide {
    let masks = DiffMasks::default();
    let diff = compute_text_diff_masked(left, right, false, &masks);
    let rows = build_side_by_side_rows(&diff.lines);
    let marks = row_marks(DiffMode::Lines, &rows, false, &masks);
    (Rc::from(rows), Rc::from(marks))
}

/// Text modes: one row per line pair, A left and B right, in one scroll so both sides move
/// together. Its keys are `<key>-diff`, `<key>-diff-scroll` and `<key>-row-<n>`: Comparer's
/// is `comparer`, and Workflows' expected and actual use it too.
pub(crate) fn line_rows(
    rows: &[SideBySideRow],
    marks: &[(LineMark, LineMark)],
    cx: &Cx,
    key: &str,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (rem_tint, rem_word) = tints(t, true);
    let (add_tint, add_word) = tints(t, false);

    let mut list = col()
        .key(format!("{key}-diff"))
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, &format!("{key}-diff-scroll"), ui::Surface::Well)
        .pad_xy(0.0, space::SM);

    let shown = rows.len().min(MAX_RENDERED_DIFF_LINES);
    let none = (LineMark::None, LineMark::None);
    for (idx, r) in rows.iter().take(shown).enumerate() {
        let (left, right) = marks.get(idx).unwrap_or(&none);
        let l_sign = if r.left_kind == SideCellKind::Removed {
            "-"
        } else {
            " "
        };
        let r_sign = if r.right_kind == SideCellKind::Added {
            "+"
        } else {
            " "
        };
        list = list.child(
            row()
                .key(format!("{key}-row-{idx}"))
                .w_full()
                .shrink(0.0)
                .child(side_cell(
                    cx,
                    l_sign,
                    t.colors.danger,
                    r.left_line,
                    marked_line(cx, &r.left_text, left, rem_word),
                    left.is_whole().then_some(rem_tint),
                ))
                .child(ui::vdivider(t))
                .child(side_cell(
                    cx,
                    r_sign,
                    t.colors.success,
                    r.right_line,
                    marked_line(cx, &r.right_text, right, add_word),
                    right.is_whole().then_some(add_tint),
                )),
        );
    }

    if rows.len() > shown {
        list = list.child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(ui::text::caption(
                    t,
                    cx.format(
                        "comparer.first_rows",
                        &[("shown", &shown), ("total", &rows.len())],
                    ),
                )),
        );
    }
    list
}

/// Bytes: hex rows, A's bytes left and B's right at the same offsets, changed bytes marked,
/// then the changed ranges.
fn byte_rows(diff: &ByteDiffResult, left: &[u8], right: &[u8], width: f32, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let size = ui::text::data_size(t);
    let rem_bg = t.colors.danger.with_alpha(0.28);
    let add_bg = t.colors.success.with_alpha(0.28);

    let mut scroll = col()
        .key("comparer-diff")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .fade_scroll_y(cx, "comparer-diff-scroll", ui::Surface::Well)
        .pad_xy(0.0, space::SM);

    if left.len() > MAX_HEX_VIEW_BYTES || right.len() > MAX_HEX_VIEW_BYTES {
        scroll = scroll.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(
                    ui::text::label(
                        t,
                        cx.format("comparer.too_big", &[("bytes", &MAX_HEX_VIEW_BYTES)]),
                    )
                    .key("comparer-byte-large")
                    .color(t.colors.warning)
                    .max_lines(3),
                ),
        );
    } else {
        // As many bytes a row as fit in half the region beside the gutter, offset and line.
        let byte_w = ui::data_w(size, "00 ");
        let fixed =
            tk.inset + space::MD + space::SM + ui::data_w(size, "00000000") + space::SM + tk.gap;
        // Both sides also keep the trailing inset and the scroll bar clear.
        let room = (width / 2.0 - fixed - tk.inset - 1.0).max(byte_w * 4.0);
        let per_row = match (room / byte_w) as usize {
            n if n >= 16 => 16,
            n if n >= 8 => 8,
            _ => 4,
        };
        let (l_mask, r_mask) = byte_change_masks(diff, left.len(), right.len());
        let rows = left.len().max(right.len()).div_ceil(per_row);
        let side = |bytes: &[u8], mask: &[bool], at: usize, tint: weft::Color| -> (bool, El<App>) {
            let end = (at + per_row).min(bytes.len());
            let chunk = if at < end { &bytes[at..end] } else { &[][..] };
            let mut any = false;
            let spans: Vec<Span> = chunk
                .iter()
                .enumerate()
                .map(|(i, &b)| {
                    let sp = span(byte_hex(b))
                        .mono()
                        .size(size)
                        .color(t.colors.text_body);
                    if mask.get(at + i).copied().unwrap_or(false) {
                        any = true;
                        sp.background(tint)
                    } else {
                        sp
                    }
                })
                .collect();
            (any, rich(spans).selectable())
        };
        for r in 0..rows {
            let at = r * per_row;
            let (l_any, l_el) = side(left, &l_mask, at, rem_bg);
            let (r_any, r_el) = side(right, &r_mask, at, add_bg);
            let offset = format!("{at:08x}");
            let cell = |sign: &str, color: weft::Color, el: El<App>| {
                row()
                    .w(0.0)
                    .grow(1.0)
                    .pad_xy(tk.gap, space::XXS)
                    .pad_start(tk.inset)
                    .gap(space::SM)
                    .align(Align::Start)
                    .child(
                        ui::text::data(t, sign)
                            .color(color)
                            .w(space::MD)
                            .shrink(0.0),
                    )
                    .child(ui::text::data_muted(t, offset.clone()).shrink(0.0))
                    .child(el.w(0.0).grow(1.0))
            };
            scroll = scroll.child(
                row()
                    .key(format!("comparer-hex-row-{r}"))
                    .w_full()
                    .shrink(0.0)
                    .child(cell(if l_any { "-" } else { " " }, t.colors.danger, l_el))
                    .child(ui::vdivider(t))
                    .child(cell(if r_any { "+" } else { " " }, t.colors.success, r_el)),
            );
        }
    }

    let changed: Vec<_> = diff
        .ranges
        .iter()
        .filter(|r| r.op != DiffOp::Equal)
        .collect();
    scroll = scroll.child(
        row()
            .key("comparer-byte-ranges-head")
            .w_full()
            .shrink(0.0)
            .h(tk.row_h)
            .pad_xy(tk.inset, 0.0)
            .gap(tk.gap)
            .align(Align::Center)
            .child(ui::text::body_strong(t, cx.text("comparer.ranges")))
            .child(ui::text::label(t, changed.len().to_string()).color(t.colors.text_muted)),
    );
    if changed.is_empty() {
        scroll = scroll.child(
            row()
                .w_full()
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .align(Align::Center)
                .child(ui::text::label(t, cx.text("comparer.identical"))),
        );
    }
    for (i, r) in changed.iter().take(MAX_LISTED_BYTE_RANGES).enumerate() {
        let (sign, color, words) = match r.op {
            DiffOp::Added => ("+", t.colors.success, cx.text("comparer.added_in_b")),
            _ => ("-", t.colors.danger, cx.text("comparer.removed_from_a")),
        };
        let offset = if r.op == DiffOp::Added {
            r.right_offset
        } else {
            r.left_offset
        };
        scroll = scroll.child(
            row()
                .key(format!("comparer-byte-range-{i}"))
                .w_full()
                .shrink(0.0)
                .h(tk.row_h)
                .pad_xy(tk.inset, 0.0)
                .gap(space::SM)
                .align(Align::Center)
                .child(
                    ui::text::data(t, sign)
                        .color(color)
                        .w(space::MD)
                        .shrink(0.0),
                )
                .child(ui::text::data(t, format!("{} B", r.len)).shrink(0.0))
                .child(
                    ui::text::label(t, words)
                        .color(t.colors.text_muted)
                        .shrink(0.0),
                )
                .child(ui::text::data(t, format!("0x{offset:08x}")).shrink(0.0)),
        );
    }
    scroll
}

/// A's and B's texts, for find's read-only A and B scopes.
pub(crate) fn find_side(app: &App, left: bool) -> &str {
    let c = &app.comparer;
    c.item(if left { c.a } else { c.b })
        .map_or("", |i| i.text.as_str())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use proxy::compute_text_diff;

    fn words() -> Strings {
        crate::i18n::catalogs().unwrap().strings_for::<&str>(&[])
    }

    fn no_masks() -> DiffMasks {
        DiffMasks::default()
    }

    #[test]
    fn masks_make_matching_lines_equal_and_a_bad_mask_keeps_the_last_good_ones() {
        let mut c = State::default();
        c.clear();
        c.add("A", "Date: Mon\nid=1".into());
        c.add("B", "Date: Tue\nid=2".into());
        assert_eq!(c.hunks.len(), 1, "the two changed lines are one run");
        c.set_masks("^Date: .*$".into());
        assert!(c.masks_error.is_none());
        let ComputedDiff::Lines(d) = c.computed.clone().unwrap() else {
            panic!("expected a line diff");
        };
        assert_eq!((d.equal_lines, d.removed_lines, d.added_lines), (1, 1, 1));
        c.set_masks("^Date: .*$\n(".into());
        assert!(c.masks_error.is_some());
        assert_eq!(c.masks_count(), 2);
        let ComputedDiff::Lines(d) = c.computed.clone().unwrap() else {
            panic!("expected a line diff");
        };
        assert_eq!(d.equal_lines, 1, "the last good masks stay in force");
    }

    #[test]
    fn differences_are_found_per_run_and_stepped_through_round_the_ends() {
        let changed = [false, true, true, false, true, false, true];
        assert_eq!(hunk_starts(&changed, 100), [1, 4, 6]);
        assert_eq!(hunk_starts(&changed, 5), [1, 4]);
        assert_eq!(step_hunk(3, None, true), Some(0));
        assert_eq!(step_hunk(3, None, false), Some(2));
        assert_eq!(step_hunk(3, Some(2), true), Some(0));
        assert_eq!(step_hunk(3, Some(0), false), Some(2));
        assert_eq!(step_hunk(0, None, true), None);
    }

    #[test]
    fn line_diff_summary_tracks_added_removed_changed_and_whitespace() {
        let left = "line 1\nrole: user_a\nonly left";
        let right = "line 1\nrole: user_b\nonly right\nextra line";
        let diff = compute_diff(DiffMode::Lines, left, right, false, &no_masks());
        let summary = summarize_diff(&diff);
        assert_eq!(summary.unchanged, 1);
        assert_eq!(summary.removed, 2);
        assert_eq!(summary.added, 3);
        assert_eq!(summary.changed, 2);
        assert_eq!(summary.unit, "lines");

        let ws_diff = compute_diff(DiffMode::Lines, "a   b\nc", "a b\nc", true, &no_masks());
        let ws_sum = summarize_diff(&ws_diff);
        assert_eq!(ws_sum.added, 0);
        assert_eq!(ws_sum.removed, 0);
        assert_eq!(ws_sum.unchanged, 2);
    }

    #[test]
    fn word_diff_summary_reports_added_and_removed_words() {
        let diff = compute_diff(
            DiffMode::Words,
            "owner alice role user",
            "owner alice role admin extra",
            false,
            &no_masks(),
        );
        let summary = summarize_diff(&diff);
        assert!(summary.added >= 2);
        assert!(summary.removed >= 1);
        assert!(summary.changed >= 1);
        assert_eq!(summary.unit, "words");
    }

    #[test]
    fn byte_diff_summary_and_masks_identify_changed_offsets() {
        let diff = compute_diff(DiffMode::Bytes, "ABCD", "ABXYD", false, &no_masks());
        let summary = summarize_diff(&diff);
        assert_eq!(summary.left_bytes, 4);
        assert_eq!(summary.right_bytes, 5);
        assert_eq!(summary.removed, 1);
        assert_eq!(summary.added, 2);
        assert_eq!(summary.unchanged, 3);
        // "C" became "XY": one byte replaced, one more added.
        assert_eq!(summary.changed, 1);

        if let ComputedDiff::Bytes(b) = &diff {
            let (lm, rm) = byte_change_masks(b, 4, 5);
            assert_eq!(lm, vec![false, false, true, false]);
            assert_eq!(rm, vec![false, false, true, true, false]);
        } else {
            panic!("expected byte diff");
        }
    }

    #[test]
    fn received_parts_fill_a_then_b_then_the_newest_two_are_compared() {
        let ws = tempfile::tempdir().unwrap();
        let mut app = App::new(ws.path(), true);
        let mut act = Act::default();
        app.comparer.clear();
        let msg = Message {
            request: "GET /a HTTP/1.1\n\n".to_string(),
            response: Some("HTTP/1.1 200 OK\n\nfirst".to_string()),
            source: "History".to_string(),
            ..Message::default()
        };
        receive(&mut app, &mut act, &msg, Part::Response);
        receive(&mut app, &mut act, &msg, Part::Request);
        assert_eq!(
            app.shell.tabs[app.shell.active].focus,
            Pane::Comparer.into()
        );
        let c = &app.comparer;
        assert_eq!(c.items.len(), 2);
        assert_eq!(c.items[0].text, "HTTP/1.1 200 OK\n\nfirst");
        assert_eq!(c.items[0].source, "History response");
        assert_eq!(c.items[1].text, "GET /a HTTP/1.1\n\n");
        assert_eq!((c.a, c.b), (Some(c.items[0].id), Some(c.items[1].id)));
        assert!(c.computed.is_some());

        receive(&mut app, &mut act, &msg, Part::Response);
        let c = &app.comparer;
        assert_eq!((c.a, c.b), (Some(c.items[1].id), Some(c.items[2].id)));
        assert_eq!(find_side(&app, true), "GET /a HTTP/1.1\n\n");
    }

    #[test]
    fn side_by_side_is_the_default_layout_and_the_line_diff_keeps_its_order() {
        let mut c = State::default();
        assert_eq!(c.layout, LineLayout::SideBySide);
        c.clear();
        c.add("x", "same\nold\n".to_string());
        c.add("y", "same\nnew\n".to_string());
        let ops: Vec<DiffOp> = c.lines.iter().map(|l| l.op).collect();
        assert_eq!(ops, vec![DiffOp::Equal, DiffOp::Removed, DiffOp::Added]);
        // Side by side pairs the same diff into rows.
        assert_eq!(c.rows.len(), 2);

        c.mode = DiffMode::Bytes;
        c.recompute();
        assert!(c.lines.is_empty());
    }

    #[test]
    fn marks_swap_instead_of_doubling_and_removing_a_marked_item_stops_the_diff() {
        let mut c = State::default();
        let (one, two) = (c.items[0].id, c.items[1].id);
        let three = c.add("Pasted", "third".to_string());
        assert_eq!((c.a, c.b), (Some(two), Some(three)));
        c.mark(three, false);
        assert_eq!((c.a, c.b), (Some(three), Some(two)));
        c.mark(one, true);
        assert_eq!((c.a, c.b), (Some(three), Some(one)));
        c.remove(one);
        assert_eq!(c.b, None);
        assert!(c.computed.is_none());
    }

    #[test]
    fn side_by_side_rows_pair_removed_and_added_hunks() {
        let diff = compute_text_diff("a\nb\nc", "a\nx\ny\nc", false);
        let rows = build_side_by_side_rows(&diff.lines);
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0].left_kind, SideCellKind::Equal);
        assert_eq!(rows[1].left_kind, SideCellKind::Removed);
        assert_eq!(rows[1].right_kind, SideCellKind::Added);
        assert_eq!(rows[2].left_kind, SideCellKind::Empty);
        assert_eq!(rows[2].right_kind, SideCellKind::Added);
        assert_eq!(rows[3].left_kind, SideCellKind::Equal);
    }

    fn diff_window(mode: DiffMode, layout: LineLayout) -> (tempfile::TempDir, weft::Runtime<App>) {
        diff_window_of(
            mode,
            layout,
            "same line\nalpha beta gamma\nlast",
            "same line\nalpha BETA gamma\nlast",
        )
    }

    fn diff_window_of(
        mode: DiffMode,
        layout: LineLayout,
        a: &str,
        b: &str,
    ) -> (tempfile::TempDir, weft::Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir =
            crate::backend::workspace_catalog::create_workspace_dir(&temp.path().join("w"), "W")
                .unwrap();
        let mut app = App::new(&dir, true);
        app.comparer.clear();
        app.comparer.mode = mode;
        app.comparer.layout = layout;
        app.comparer.add("A", a.into());
        app.comparer.add("B", b.into());
        let mut rt = weft::Runtime::new(
            app,
            |app: &App, cx: &Cx| diff_region(app, cx, 900.0),
            (900.0, 600.0),
            1.0,
            false,
        );
        rt.set_fonts(ui::fonts());
        rt.advance(0.1);
        (temp, rt)
    }

    /// The widths of the red and green tints the frame draws: a row's fill is as wide as its
    /// side, a marked word's as wide as the word.
    fn tint_widths(rt: &mut weft::Runtime<App>) -> Vec<f32> {
        let number = |s: &str, name: &str| -> f32 {
            let at = s.find(name).expect(name) + name.len();
            s[at..]
                .split([',', ' ', '}', ')'])
                .next()
                .unwrap()
                .parse()
                .unwrap()
        };
        rt.frame()
            .cmds
            .iter()
            .map(|c| format!("{c:?}"))
            .filter(|s| s.starts_with("Rect {"))
            .filter_map(|s| {
                let (r, g, a) = (number(&s, " r: "), number(&s, " g: "), number(&s, " a: "));
                let tinted = ((a - 0.14).abs() < 0.005 || (a - 0.28).abs() < 0.005)
                    && ((r > g + 0.3) || (g > r + 0.3));
                (tinted && number(&s, " w: ") > 1.5).then(|| number(&s, " w: "))
            })
            .collect()
    }

    #[test]
    fn one_changed_word_marks_only_that_word_in_words_and_the_whole_line_in_lines() {
        let (left, right) = ("alpha beta gamma", "alpha BETA gamma");
        let (l, r) = mark_pair(DiffMode::Words, Some(left), Some(right), false, &no_masks());
        let word = |mark: &LineMark| -> Vec<String> {
            match mark {
                LineMark::Words { text, ranges } => {
                    ranges.iter().map(|r| text[r.clone()].to_string()).collect()
                }
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(word(&l), ["beta"]);
        assert_eq!(word(&r), ["BETA"]);
        assert!(
            matches!(&l, LineMark::Words { ranges, .. } if ranges.len() == 1 && ranges[0] == (6..10))
        );

        let (l, r) = mark_pair(DiffMode::Lines, Some(left), Some(right), false, &no_masks());
        assert_eq!((l, r), (LineMark::Whole, LineMark::Whole));
    }

    #[test]
    fn words_draw_a_tint_behind_the_changed_word_only_and_lines_tint_the_whole_line() {
        for layout in [LineLayout::Unified, LineLayout::SideBySide] {
            let (_dir, mut rt) = diff_window(DiffMode::Words, layout);
            let widths = tint_widths(&mut rt);
            assert_eq!(
                widths.len(),
                2,
                "{layout:?} words: one word a side {widths:?}"
            );
            assert!(
                widths.iter().all(|w| *w < 60.0),
                "{layout:?} words: a tint the width of the word, not of the line: {widths:?}"
            );

            let (_dir, mut rt) = diff_window(DiffMode::Lines, layout);
            let widths = tint_widths(&mut rt);
            assert_eq!(
                widths.len(),
                2,
                "{layout:?} lines: one line a side {widths:?}"
            );
            assert!(
                widths.iter().all(|w| *w > 300.0),
                "{layout:?} lines: the line's whole width: {widths:?}"
            );
        }
    }

    #[test]
    fn a_line_with_no_partner_is_all_changed_words_in_words_and_whole_in_lines() {
        let diff = compute_text_diff("a\nb", "a\nx y\nz", false);
        let rows = build_side_by_side_rows(&diff.lines);
        let marks = row_marks(DiffMode::Words, &rows, false, &no_masks());
        assert_eq!(marks[0], (LineMark::None, LineMark::None));
        // The unpaired added line "z": every word of it.
        assert!(
            matches!(&marks[2].1, LineMark::Words { text, ranges } if text == "z" && ranges.len() == 1 && ranges[0] == (0..1))
        );
        assert_eq!(marks[2].0, LineMark::None);
        let marks = line_marks(DiffMode::Lines, &diff.lines, false, &no_masks());
        assert_eq!(marks[0], LineMark::None);
        assert!(marks[1..].iter().all(|m| *m == LineMark::Whole));
    }

    #[test]
    fn a_line_too_long_for_the_word_diff_is_shown_whole_with_a_note() {
        let long = |tail: &str| format!("{}{tail}", "ab ".repeat(40_000));
        let (left, right) = (long("one"), long("two"));
        assert_eq!(left.len(), 120_003);
        let (l, r) = mark_pair(
            DiffMode::Words,
            Some(&left),
            Some(&right),
            false,
            &DiffMasks::default(),
        );
        assert_eq!((l, r), (LineMark::TooLong, LineMark::TooLong));

        for layout in [LineLayout::Unified, LineLayout::SideBySide] {
            let (_t, mut rt) = diff_window_of(DiffMode::Words, layout, &left, &right);
            let c = &rt.state().comparer;
            assert_eq!(c.mode, DiffMode::Words);
            let note = too_long_note(&words(), c).unwrap();
            assert_eq!(
                note.0,
                "2 lines too long for word marks; shown as whole lines"
            );
            // Both lines are tinted whole, not cut to the words the diff reached. In one column
            // the second starts far below the first, and only what is in sight is drawn.
            let mut widths = tint_widths(&mut rt);
            if layout == LineLayout::Unified {
                assert_eq!(widths.len(), 1, "the first line: {widths:?}");
                assert!(rt.scroll_to_end("comparer-diff-scroll"));
                widths.extend(tint_widths(&mut rt));
            }
            assert_eq!(widths.len(), 2, "{layout:?} {widths:?}");
            assert!(widths.iter().all(|w| *w > 300.0), "{layout:?} {widths:?}");
        }
    }

    #[test]
    fn the_strip_counts_the_changes_and_steps_through_them() {
        let mut c = State::default();
        c.clear();
        c.add("A", "a\nb\nc\nd\ne".into());
        c.add("B", "a\nB\nc\nD\ne".into());
        let computed = c.computed.clone().unwrap();
        assert_eq!(changes_words(&words(), &c, &computed), "2 changes");
        c.hunk = step_hunk(c.hunks.len(), c.hunk, true);
        assert_eq!(changes_words(&words(), &c, &computed), "Change 1 of 2");
        c.hunk = step_hunk(c.hunks.len(), c.hunk, false);
        assert_eq!(changes_words(&words(), &c, &computed), "Change 2 of 2");
        c.clear();
        c.add("A", "same".into());
        c.add("B", "same".into());
        let computed = c.computed.clone().unwrap();
        assert_eq!(changes_words(&words(), &c, &computed), "No changes");
    }
}
