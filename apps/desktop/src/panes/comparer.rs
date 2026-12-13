//! Comparer pane: live word, line (unified & side-by-side), and byte-level diffing with
//! recent traffic quick-loaders from the workspace store.

use penta_core::store::{TrafficPage, TrafficQueryFilter, TrafficSort};
use penta_proxy::{
    ByteDiffResult, DiffLine, DiffOp, DiffResult, WordDiffResult, compute_byte_diff,
    compute_text_diff, compute_word_diff,
};
use weft::kit::{Banner, MenuOption, Tone};
use weft::{Act, Align, Builtin, Cx, El, Family, col, rich, row, span, text, text_area, wrap_row};

use crate::App;
use crate::panes::Pane;
use crate::ui::{self, Item, Kind, Size, Tokens, space};

const DEFAULT_LEFT: &str =
    "HTTP/1.1 200 OK\nX-Role: user_a\n{\"invoice_id\": 101, \"owner\": \"alice\"}";
const DEFAULT_RIGHT: &str = "HTTP/1.1 200 OK\nX-Role: user_b\n{\"invoice_id\": 101, \"owner\": \"alice\", \"leaked\": true}";
const MAX_RECENT_TRAFFIC: usize = 40;
const MAX_HEX_VIEW_BYTES: usize = 8 * 1024;
const MAX_LISTED_BYTE_RANGES: usize = 200;
const MAX_RENDERED_DIFF_LINES: usize = 500;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffMode {
    Words,
    Lines,
    Bytes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineLayout {
    Unified,
    SideBySide,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Open {
    Mode,
    Layout,
    LoadLeft,
    LoadRight,
}

#[derive(Debug, Clone)]
pub struct RecentTraffic {
    pub id: i64,
    pub label: String,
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
    left: String,
    right: String,
    recent: Vec<RecentTraffic>,
    recent_loaded: bool,
    loading_side: Option<Side>,
    computed: ComputedDiff,
}

impl Default for State {
    fn default() -> Self {
        let left = DEFAULT_LEFT.to_string();
        let right = DEFAULT_RIGHT.to_string();
        let computed = ComputedDiff::Lines(compute_text_diff(&left, &right, false));
        Self {
            mode: DiffMode::Lines,
            layout: LineLayout::Unified,
            ignore_whitespace: false,
            open: None,
            left,
            right,
            recent: Vec::new(),
            recent_loaded: false,
            loading_side: None,
            computed,
        }
    }
}

impl State {
    fn recompute(&mut self) {
        self.computed = compute_diff(self.mode, &self.left, &self.right, self.ignore_whitespace);
    }
}

pub fn opened(app: &mut App, _act: &mut Act) {
    refresh_recent_traffic(app);
}

// ---- Pure computation helpers -------------------------------------------------------------

pub fn compute_diff(
    mode: DiffMode,
    left: &str,
    right: &str,
    ignore_whitespace: bool,
) -> ComputedDiff {
    match mode {
        DiffMode::Words => ComputedDiff::Words(compute_word_diff(left, right, ignore_whitespace)),
        DiffMode::Lines => ComputedDiff::Lines(compute_text_diff(left, right, ignore_whitespace)),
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
                unit: "B",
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

fn line_count(text: &str) -> usize {
    if text.is_empty() {
        0
    } else {
        text.lines().count()
    }
}

fn byte_hex(b: u8) -> String {
    let mut s = String::with_capacity(3);
    s.push(char::from(HEX_DIGITS[usize::from(b >> 4)]));
    s.push(char::from(HEX_DIGITS[usize::from(b & 0x0f)]));
    s.push(' ');
    s
}

// ---- Actions ------------------------------------------------------------------------------

fn refresh_recent_traffic(app: &mut App) {
    let Some(host) = app.host.clone() else {
        return;
    };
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
        if let Ok(res) = result {
            app.comparer.recent = res
                .rows
                .into_iter()
                .map(|r| {
                    let rec = r.record;
                    let short_path: String = rec.path.chars().take(36).collect();
                    RecentTraffic {
                        id: rec.id,
                        label: format!(
                            "#{} {} {} ({})",
                            rec.id, rec.method, short_path, rec.status_code
                        ),
                    }
                })
                .collect();
        }
    });
}

fn load_traffic_into(app: &mut App, side: Side, index: usize) {
    let Some(entry) = app.comparer.recent.get(index) else {
        return;
    };
    let id = entry.id;
    let Some(host) = app.host.clone() else {
        return;
    };
    app.comparer.loading_side = Some(side);
    app.spawn(host.traffic_detail(id), move |app, _, result| {
        app.comparer.loading_side = None;
        match result {
            Ok(detail) => {
                let payload = if !detail.response_text.is_empty() {
                    detail.response_text
                } else {
                    detail.request_text
                };
                match side {
                    Side::Left => app.comparer.left = payload,
                    Side::Right => app.comparer.right = payload,
                }
                app.comparer.recompute();
                app.toast(
                    Tone::Neutral,
                    format!(
                        "Loaded exchange #{id} into {} side.",
                        match side {
                            Side::Left => "left",
                            Side::Right => "right",
                        }
                    ),
                );
            }
            Err(err) => app.toast(Tone::Danger, format!("Could not load #{id}: {err}")),
        }
    });
}

fn set_mode(app: &mut App, mode: DiffMode) {
    app.comparer.mode = mode;
    app.comparer.open = None;
    app.comparer.recompute();
}

fn toggle_ignore_whitespace(app: &mut App) {
    app.comparer.ignore_whitespace = !app.comparer.ignore_whitespace;
    app.comparer.recompute();
}

fn swap_sides(app: &mut App) {
    std::mem::swap(&mut app.comparer.left, &mut app.comparer.right);
    app.comparer.recompute();
}

fn clear_sides(app: &mut App) {
    app.comparer.left.clear();
    app.comparer.right.clear();
    app.comparer.recompute();
}

// ---- Sizing helpers -----------------------------------------------------------------------

fn button_w(tk: &Tokens, label: &str, icon: bool) -> f32 {
    let glyph = if icon { tk.icon + space::SM } else { 0.0 };
    ui::text_w(tk.text.body.size, label) + 2.0 * space::MD + glyph
}

/// How wide a `ui::select` showing `label` and `options` is: its longest words and chevron, up
/// to the select's `max_w`.
fn select_w<'a>(tk: &Tokens, options: impl IntoIterator<Item = &'a str>, max_w: f32) -> f32 {
    let longest = options
        .into_iter()
        .map(|o| ui::text_w(tk.text.label.size, o))
        .fold(0.0, f32::max);
    (longest + space::LG + space::XXL).min(max_w)
}

fn segments_w(tk: &Tokens, labels: &[&str]) -> f32 {
    labels.iter().map(|l| button_w(tk, l, false)).sum::<f32>()
}

fn opener(which: Open) -> impl Fn(&mut App, bool) + 'static {
    move |s: &mut App, open: bool| s.comparer.open = open.then_some(which)
}

// ---- View ---------------------------------------------------------------------------------

pub fn view(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let width = app.pane_width(cx, Pane::Comparer);
    let size = Size::of(width);

    col()
        .key("comparer-pane")
        .w_full()
        .h_full()
        .child(toolbar(app, width, size, cx))
        .child(ui::divider(t))
        .child(inputs_section(app, size, cx))
        .child(ui::divider(t))
        .child(diff_output_section(app, size, cx))
}

fn toolbar(app: &App, width: f32, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let c = &app.comparer;

    const MODES: [&str; 3] = ["Words", "Lines", "Bytes"];
    let mode_idx = match c.mode {
        DiffMode::Words => 0,
        DiffMode::Lines => 1,
        DiffMode::Bytes => 2,
    };
    let mode_seg = ui::segmented("comparer-mode", "Diff mode", MODES)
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
        .fold(size, c.open == Some(Open::Mode), opener(Open::Mode))
        .build(cx);
    let mode_w = if size == Size::Compact {
        button_w(&tk, MODES[mode_idx], true)
    } else {
        segments_w(&tk, &MODES)
    };

    let mut tb = ui::toolbar("comparer-toolbar", width).start(Item::new(mode_seg, mode_w));

    if c.mode == DiffMode::Lines {
        const LAYOUTS: [&str; 2] = ["Unified", "Side by side"];
        let lay_idx = usize::from(c.layout == LineLayout::SideBySide);
        let lay_seg = ui::segmented("comparer-layout", "Line diff layout", LAYOUTS)
            .selected(Some(lay_idx))
            .on_select(|s: &mut App, _, i| {
                s.comparer.layout = if i == 1 {
                    LineLayout::SideBySide
                } else {
                    LineLayout::Unified
                };
                s.comparer.open = None;
            })
            .fold(size, c.open == Some(Open::Layout), opener(Open::Layout))
            .build(cx);
        let lay_w = if size == Size::Compact {
            button_w(&tk, LAYOUTS[lay_idx], true)
        } else {
            segments_w(&tk, &LAYOUTS)
        };
        let lay_menu = vec![
            MenuOption::new("Unified")
                .checked(c.layout == LineLayout::Unified)
                .on_press(|s: &mut App, _| s.comparer.layout = LineLayout::Unified),
            MenuOption::new("Side by side")
                .checked(c.layout == LineLayout::SideBySide)
                .on_press(|s: &mut App, _| s.comparer.layout = LineLayout::SideBySide),
        ];
        tb = tb
            .start(Item::new(lay_seg, lay_w).fold(5, MenuOption::new("Layout").submenu(lay_menu)));
    }

    if c.mode != DiffMode::Bytes {
        let ws_chip = ui::chip_toggle(
            cx,
            "comparer-ignore-ws",
            "Ignore whitespace",
            c.ignore_whitespace,
        )
        .on_change(|s: &mut App, _, _| toggle_ignore_whitespace(s))
        .build(cx);
        tb = tb.start(
            Item::new(ws_chip, button_w(&tk, "Ignore whitespace", false)).fold(
                4,
                MenuOption::new("Ignore whitespace")
                    .checked(c.ignore_whitespace)
                    .on_press(|s: &mut App, _| toggle_ignore_whitespace(s)),
            ),
        );
    }

    const LOAD_MAX_W: f32 = 190.0;
    let recent_labels: Vec<String> = c.recent.iter().map(|r| r.label.clone()).collect();
    let recent_w = |label: &str| {
        select_w(
            &tk,
            std::iter::once(label).chain(recent_labels.iter().map(String::as_str)),
            LOAD_MAX_W,
        )
    };
    let left_select = ui::select("comparer-load-left", "Load Left…")
        .options(recent_labels.iter().cloned())
        .open(c.open == Some(Open::LoadLeft))
        .on_open(opener(Open::LoadLeft))
        .on_choose(|s: &mut App, i| load_traffic_into(s, Side::Left, i))
        .max_w(LOAD_MAX_W)
        .build(cx);
    let left_menu: Vec<MenuOption<App>> = c
        .recent
        .iter()
        .enumerate()
        .map(|(i, r)| {
            MenuOption::new(r.label.clone())
                .on_press(move |s: &mut App, _| load_traffic_into(s, Side::Left, i))
        })
        .collect();
    tb = tb.start(
        Item::new(left_select, recent_w("Load Left…")).fold(
            2,
            MenuOption::new("Load traffic into Left")
                .disabled(left_menu.is_empty())
                .submenu(left_menu),
        ),
    );

    let right_select = ui::select("comparer-load-right", "Load Right…")
        .options(recent_labels.iter().cloned())
        .open(c.open == Some(Open::LoadRight))
        .on_open(opener(Open::LoadRight))
        .on_choose(|s: &mut App, i| load_traffic_into(s, Side::Right, i))
        .max_w(LOAD_MAX_W)
        .build(cx);
    let right_menu: Vec<MenuOption<App>> = c
        .recent
        .iter()
        .enumerate()
        .map(|(i, r)| {
            MenuOption::new(r.label.clone())
                .on_press(move |s: &mut App, _| load_traffic_into(s, Side::Right, i))
        })
        .collect();
    tb = tb.start(
        Item::new(right_select, recent_w("Load Right…")).fold(
            1,
            MenuOption::new("Load traffic into Right")
                .disabled(right_menu.is_empty())
                .submenu(right_menu),
        ),
    );

    let refresh_btn = ui::icon_button(
        cx,
        "comparer-refresh-traffic",
        "Refresh recent traffic",
        Builtin::Refresh,
    )
    .on_press(|s: &mut App, _| refresh_recent_traffic(s))
    .build(cx);
    tb = tb.end(
        Item::new(refresh_btn, tk.control_h).fold(
            0,
            MenuOption::new("Refresh recent traffic")
                .on_press(|s: &mut App, _| refresh_recent_traffic(s)),
        ),
    );

    let swap_btn = ui::button(cx, "comparer-swap", "Swap", Kind::Quiet)
        .on_press(|s: &mut App, _| swap_sides(s))
        .build(cx);
    tb = tb.end(Item::new(swap_btn, button_w(&tk, "Swap", false)).fold(
        6,
        MenuOption::new("Swap sides").on_press(|s: &mut App, _| swap_sides(s)),
    ));

    let clear_btn = ui::button(cx, "comparer-clear", "Clear", Kind::Ghost)
        .icon(Builtin::Trash)
        .disabled(c.left.is_empty() && c.right.is_empty())
        .on_press(|s: &mut App, _| clear_sides(s))
        .build(cx);
    tb = tb.end(
        Item::new(clear_btn, button_w(&tk, "Clear", true)).fold(
            3,
            MenuOption::new("Clear both sides")
                .disabled(c.left.is_empty() && c.right.is_empty())
                .on_press(|s: &mut App, _| clear_sides(s)),
        ),
    );

    tb.build(app, cx)
}

fn inputs_section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let c = &app.comparer;

    let meta = |side: Side, text: &str| {
        if c.loading_side == Some(side) {
            ui::tag(cx, "Loading…", Tone::Accent)
        } else {
            ui::tag(
                cx,
                format!("{} B · {} lines", text.len(), line_count(text)),
                Tone::Neutral,
            )
        }
    };
    let editor_h = if size == Size::Compact { 96.0 } else { 128.0 };

    let left_box = col()
        .key("comparer-left-box")
        .w_full()
        .child(ui::section_header(
            cx,
            "comparer-left-head",
            "Left",
            [meta(Side::Left, &c.left)],
        ))
        .child(
            text_area("comparer-left-input")
                .label("Comparer left input")
                .value(&c.left)
                .placeholder("Paste left text or pick a recent exchange…")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| {
                    s.comparer.left = v.to_string();
                    s.comparer.recompute();
                })
                .w_full()
                .h(editor_h)
                .pad_xy(tk.inset, tk.block)
                .fill(ui::color::well(t)),
        );

    let right_box = col()
        .key("comparer-right-box")
        .w_full()
        .child(ui::section_header(
            cx,
            "comparer-right-head",
            "Right",
            [meta(Side::Right, &c.right)],
        ))
        .child(
            text_area("comparer-right-input")
                .label("Comparer right input")
                .value(&c.right)
                .placeholder("Paste right text or pick a recent exchange…")
                .family(Family::Mono)
                .font_size(ui::text::data_size(t))
                .color(t.colors.text_body)
                .spellcheck(false)
                .on_change(|s: &mut App, _, v: &str| {
                    s.comparer.right = v.to_string();
                    s.comparer.recompute();
                })
                .w_full()
                .h(editor_h)
                .pad_xy(tk.inset, tk.block)
                .fill(ui::color::well(t)),
        );

    if size == Size::Compact {
        col()
            .key("comparer-inputs")
            .w_full()
            .shrink(0.0)
            .child(left_box)
            .child(ui::divider(t))
            .child(right_box)
    } else {
        row()
            .key("comparer-inputs")
            .w_full()
            .shrink(0.0)
            .child(left_box.w(0.0).grow(1.0))
            .child(ui::vdivider(t))
            .child(right_box.w(0.0).grow(1.0))
    }
}

fn diff_output_section(app: &App, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let c = &app.comparer;

    if c.left.is_empty() && c.right.is_empty() {
        return ui::empty_state(
            cx,
            "comparer-empty",
            "Nothing to compare",
            Some("Paste two payloads above or load recent exchanges from the toolbar."),
            None,
        );
    }

    let summary = summarize_diff(&c.computed);
    let summary_bar = wrap_row()
        .key("comparer-summary")
        .w_full()
        .shrink(0.0)
        .pad_xy(tk.inset, space::SM)
        .gap(tk.gap)
        .align(Align::Center)
        .child(ui::tag(
            cx,
            format!("+{} added", summary.added),
            Tone::Success,
        ))
        .child(ui::tag(
            cx,
            format!("-{} removed", summary.removed),
            Tone::Danger,
        ))
        .child(ui::tag(
            cx,
            format!("~{} changed", summary.changed),
            if summary.changed > 0 {
                Tone::Warning
            } else {
                Tone::Neutral
            },
        ))
        .child(ui::tag(
            cx,
            format!("{} unchanged {}", summary.unchanged, summary.unit),
            Tone::Neutral,
        ))
        .child(ui::text::data_muted(
            t,
            format!("{} B vs {} B", summary.left_bytes, summary.right_bytes),
        ));

    let mut out = col()
        .key("comparer-diff-area")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .child(summary_bar)
        .child(ui::divider(t));

    if summary.coarse || summary.truncated {
        let mut msg = String::new();
        if summary.coarse {
            msg.push_str("Large diff fell back to coarse alignment. ");
        }
        if summary.truncated {
            msg.push_str("Input exceeded per-mode diff cap and was truncated.");
        }
        out = out.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(
                    Banner::callout("comparer-notice", Tone::Warning, msg.trim().to_string())
                        .build(cx),
                ),
        );
    }

    let detail = match &c.computed {
        ComputedDiff::Lines(diff) => match c.layout {
            LineLayout::Unified => unified_lines_view(diff, cx),
            LineLayout::SideBySide => side_by_side_lines_view(diff, size, cx),
        },
        ComputedDiff::Words(diff) => word_diff_view(diff, size, cx),
        ComputedDiff::Bytes(diff) => {
            byte_diff_view(diff, c.left.as_bytes(), c.right.as_bytes(), size, cx)
        }
    };

    out.child(detail)
}

fn unified_lines_view(diff: &DiffResult, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let add_bg = t.colors.success.with_alpha(0.14);
    let rem_bg = t.colors.danger.with_alpha(0.14);

    let mut list = col()
        .key("comparer-unified-lines")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .fill(ui::color::well(t));

    let shown = diff.lines.len().min(MAX_RENDERED_DIFF_LINES);
    for (idx, ln) in diff.lines.iter().take(shown).enumerate() {
        let (bg, marker, marker_color) = match ln.op {
            DiffOp::Added => (Some(add_bg), "+", t.colors.success),
            DiffOp::Removed => (Some(rem_bg), "-", t.colors.danger),
            DiffOp::Equal => (None, " ", t.colors.text_muted),
        };
        let lnum = ln.left_line.map_or_else(String::new, |n| n.to_string());
        let rnum = ln.right_line.map_or_else(String::new, |n| n.to_string());
        let mut r = row()
            .key(format!("comparer-u-line-{idx}"))
            .w_full()
            .shrink(0.0)
            .pad_xy(tk.inset, space::XXS)
            .gap(space::SM)
            .align(Align::Start)
            .child(
                ui::text::figure(t, lnum)
                    .color(t.colors.text_muted)
                    .w(36.0)
                    .shrink(0.0),
            )
            .child(
                ui::text::figure(t, rnum)
                    .color(t.colors.text_muted)
                    .w(36.0)
                    .shrink(0.0),
            )
            .child(
                ui::text::data(t, marker)
                    .color(marker_color)
                    .w(12.0)
                    .shrink(0.0),
            )
            .child(
                text(ln.text.clone())
                    .family(Family::Mono)
                    .font_size(ui::text::data_size(t))
                    .line_height(tk.text.label.line)
                    .color(t.colors.text_body)
                    .wrap(true)
                    .break_words(true)
                    .selectable()
                    .w(0.0)
                    .grow(1.0),
            );
        if let Some(fill) = bg {
            r = r.fill(fill);
        }
        list = list.child(r);
    }

    if diff.lines.len() > shown {
        list = list.child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(ui::text::caption(
                    t,
                    format!("Showing first {shown} of {} diff lines.", diff.lines.len()),
                )),
        );
    }
    list
}

fn side_by_side_lines_view(diff: &DiffResult, size: Size, cx: &Cx) -> El<App> {
    if size == Size::Compact {
        return unified_lines_view(diff, cx);
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let add_bg = t.colors.success.with_alpha(0.14);
    let rem_bg = t.colors.danger.with_alpha(0.14);
    let chg_bg = t.colors.warning.with_alpha(0.10);
    let rows = build_side_by_side_rows(&diff.lines);

    let mut list = col()
        .key("comparer-sbs-lines")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .fill(ui::color::well(t));

    let shown = rows.len().min(MAX_RENDERED_DIFF_LINES);
    for (idx, r) in rows.iter().take(shown).enumerate() {
        let l_bg = match r.left_kind {
            SideCellKind::Removed => Some(rem_bg),
            SideCellKind::Empty if r.right_kind == SideCellKind::Added => Some(chg_bg),
            _ => None,
        };
        let r_bg = match r.right_kind {
            SideCellKind::Added => Some(add_bg),
            SideCellKind::Empty if r.left_kind == SideCellKind::Removed => Some(chg_bg),
            _ => None,
        };
        let lnum = r.left_line.map_or_else(String::new, |n| n.to_string());
        let rnum = r.right_line.map_or_else(String::new, |n| n.to_string());

        let mut left_cell = row()
            .w(0.0)
            .grow(1.0)
            .pad_xy(tk.inset, space::XXS)
            .gap(space::SM)
            .align(Align::Start)
            .child(
                ui::text::figure(t, lnum)
                    .color(t.colors.text_muted)
                    .w(36.0)
                    .shrink(0.0),
            )
            .child(
                text(r.left_text.clone())
                    .family(Family::Mono)
                    .font_size(ui::text::data_size(t))
                    .line_height(tk.text.label.line)
                    .color(t.colors.text_body)
                    .wrap(true)
                    .break_words(true)
                    .selectable()
                    .w(0.0)
                    .grow(1.0),
            );
        if let Some(fill) = l_bg {
            left_cell = left_cell.fill(fill);
        }

        let mut right_cell = row()
            .w(0.0)
            .grow(1.0)
            .pad_xy(tk.inset, space::XXS)
            .gap(space::SM)
            .align(Align::Start)
            .child(
                ui::text::figure(t, rnum)
                    .color(t.colors.text_muted)
                    .w(36.0)
                    .shrink(0.0),
            )
            .child(
                text(r.right_text.clone())
                    .family(Family::Mono)
                    .font_size(ui::text::data_size(t))
                    .line_height(tk.text.label.line)
                    .color(t.colors.text_body)
                    .wrap(true)
                    .break_words(true)
                    .selectable()
                    .w(0.0)
                    .grow(1.0),
            );
        if let Some(fill) = r_bg {
            right_cell = right_cell.fill(fill);
        }

        list = list.child(
            row()
                .key(format!("comparer-sbs-row-{idx}"))
                .w_full()
                .shrink(0.0)
                .child(left_cell)
                .child(ui::vdivider(t))
                .child(right_cell),
        );
    }

    if rows.len() > shown {
        list = list.child(
            row()
                .w_full()
                .pad_xy(tk.inset, space::SM)
                .child(ui::text::caption(
                    t,
                    format!("Showing first {shown} of {} diff rows.", rows.len()),
                )),
        );
    }
    list
}

fn word_diff_view(diff: &WordDiffResult, size: Size, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let font_sz = ui::text::data_size(t);
    let rem_bg = t.colors.danger.with_alpha(0.22);
    let add_bg = t.colors.success.with_alpha(0.22);

    let left_spans: Vec<_> = diff
        .spans
        .iter()
        .filter(|s| s.op != DiffOp::Added)
        .map(|s| {
            let mut sp = span(s.text.clone())
                .mono()
                .size(font_sz)
                .color(t.colors.text_body);
            if s.op == DiffOp::Removed {
                sp = sp.background(rem_bg);
            }
            sp
        })
        .collect();

    let right_spans: Vec<_> = diff
        .spans
        .iter()
        .filter(|s| s.op != DiffOp::Removed)
        .map(|s| {
            let mut sp = span(s.text.clone())
                .mono()
                .size(font_sz)
                .color(t.colors.text_body);
            if s.op == DiffOp::Added {
                sp = sp.background(add_bg);
            }
            sp
        })
        .collect();

    let left_panel = col()
        .key("comparer-word-left")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .fill(ui::color::well(t))
        .child(
            rich(left_spans)
                .wrap(true)
                .break_words(true)
                .selectable()
                .w_full(),
        );

    let right_panel = col()
        .key("comparer-word-right")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y()
        .pad_xy(tk.inset, tk.block)
        .fill(ui::color::well(t))
        .child(
            rich(right_spans)
                .wrap(true)
                .break_words(true)
                .selectable()
                .w_full(),
        );

    if size == Size::Compact {
        col()
            .key("comparer-word-diff")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_panel)
            .child(ui::divider(t))
            .child(right_panel)
    } else {
        row()
            .key("comparer-word-diff")
            .w_full()
            .grow(1.0)
            .h(0.0)
            .child(left_panel.w(0.0).grow(1.0).h_full())
            .child(ui::vdivider(t))
            .child(right_panel.w(0.0).grow(1.0).h_full())
    }
}

fn byte_diff_view(
    diff: &ByteDiffResult,
    left: &[u8],
    right: &[u8],
    size: Size,
    cx: &Cx,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let rem_bg = t.colors.danger.with_alpha(0.22);
    let add_bg = t.colors.success.with_alpha(0.22);

    let mut scroll = col()
        .key("comparer-byte-diff")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .scroll_y();

    let too_large = left.len() > MAX_HEX_VIEW_BYTES || right.len() > MAX_HEX_VIEW_BYTES;
    if !too_large {
        let (l_mask, r_mask) = byte_change_masks(diff, left.len(), right.len());
        let left_hex = hex_dump_panel("comparer-hex-left", left, &l_mask, rem_bg, cx);
        let right_hex = hex_dump_panel("comparer-hex-right", right, &r_mask, add_bg, cx);
        let hex_pair = if size == Size::Compact {
            col()
                .w_full()
                .shrink(0.0)
                .child(left_hex)
                .child(ui::divider(t))
                .child(right_hex)
        } else {
            row()
                .w_full()
                .shrink(0.0)
                .child(left_hex.w(0.0).grow(1.0))
                .child(ui::vdivider(t))
                .child(right_hex.w(0.0).grow(1.0))
        };
        scroll = scroll.child(hex_pair).child(ui::divider(t));
    } else {
        scroll = scroll.child(
            col()
                .w_full()
                .shrink(0.0)
                .pad_xy(tk.inset, space::SM)
                .child(
                    Banner::callout(
                        "comparer-byte-large",
                        Tone::Warning,
                        format!(
                            "Inputs larger than {MAX_HEX_VIEW_BYTES} bytes show changed byte ranges only."
                        ),
                    )
                    .build(cx),
                ),
        );
    }

    let changed: Vec<_> = diff
        .ranges
        .iter()
        .filter(|r| r.op != DiffOp::Equal)
        .collect();
    scroll = scroll.child(ui::section_header(
        cx,
        "comparer-byte-ranges-head",
        "Changed byte ranges",
        [ui::tag(
            cx,
            format!("{} ranges", changed.len()),
            Tone::Neutral,
        )],
    ));

    if changed.is_empty() {
        scroll = scroll.child(
            row()
                .w_full()
                .pad_xy(tk.inset, tk.block)
                .child(ui::text::label(t, "Inputs are byte-for-byte identical.")),
        );
    } else {
        scroll = scroll
            .child(
                row()
                    .w_full()
                    .shrink(0.0)
                    .h(tk.row_h)
                    .pad_xy(tk.inset, 0.0)
                    .gap(tk.gap)
                    .align(Align::Center)
                    .child(ui::text::label(t, "Op").w(32.0))
                    .child(ui::text::label(t, "Left offset").w(104.0))
                    .child(ui::text::label(t, "Right offset").w(104.0))
                    .child(ui::text::label(t, "Length").w(80.0)),
            )
            .child(ui::divider(t));

        for (i, r) in changed.iter().take(MAX_LISTED_BYTE_RANGES).enumerate() {
            let (op_str, op_color, row_bg) = match r.op {
                DiffOp::Added => ("+", t.colors.success, t.colors.success.with_alpha(0.12)),
                DiffOp::Removed => ("-", t.colors.danger, t.colors.danger.with_alpha(0.12)),
                DiffOp::Equal => (" ", t.colors.text_muted, weft::Color::TRANSPARENT),
            };
            scroll = scroll
                .child(
                    row()
                        .key(format!("comparer-byte-range-{i}"))
                        .w_full()
                        .shrink(0.0)
                        .h(tk.row_h)
                        .pad_xy(tk.inset, 0.0)
                        .gap(tk.gap)
                        .align(Align::Center)
                        .fill(row_bg)
                        .child(ui::text::data(t, op_str).color(op_color).w(32.0))
                        .child(ui::text::data(t, format!("0x{:08x}", r.left_offset)).w(104.0))
                        .child(ui::text::data(t, format!("0x{:08x}", r.right_offset)).w(104.0))
                        .child(ui::text::figure(t, format!("{} B", r.len)).w(80.0)),
                )
                .child(ui::divider(t));
        }
    }

    scroll
}

fn hex_dump_panel(
    key: &str,
    bytes: &[u8],
    mask: &[bool],
    highlight: weft::Color,
    cx: &Cx,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let font_sz = ui::text::data_size(t);
    let mut out = col()
        .key(key)
        .w_full()
        .pad_xy(tk.inset, tk.block)
        .gap(space::XXS)
        .fill(ui::color::well(t));

    if bytes.is_empty() {
        return out.child(ui::text::data_muted(t, "(empty)"));
    }

    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let offset = row_idx * 16;
        let mut spans = Vec::with_capacity(chunk.len() + 1);
        spans.push(
            span(format!("{offset:08x}  "))
                .mono()
                .size(font_sz)
                .color(t.colors.text_muted),
        );
        for (i, &b) in chunk.iter().enumerate() {
            let mut sp = span(byte_hex(b))
                .mono()
                .size(font_sz)
                .color(t.colors.text_body);
            if mask.get(offset + i).copied().unwrap_or(false) {
                sp = sp.background(highlight);
            }
            spans.push(sp);
        }
        out = out.child(
            rich(spans)
                .wrap(true)
                .break_words(true)
                .selectable()
                .w_full(),
        );
    }
    out
}

/// The left and right inputs, for find and replace.
pub(crate) fn find_side(app: &App, left: bool) -> &str {
    if left {
        &app.comparer.left
    } else {
        &app.comparer.right
    }
}

/// Find and replace's change of the left input: what typing in it does.
pub(crate) fn find_set_left(app: &mut App, text: &str) {
    app.comparer.left = text.to_string();
    app.comparer.recompute();
}

/// Find and replace's change of the right input: what typing in it does.
pub(crate) fn find_set_right(app: &mut App, text: &str) {
    app.comparer.right = text.to_string();
    app.comparer.recompute();
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn line_diff_summary_tracks_added_removed_changed_and_whitespace() {
        let left = "line 1\nrole: user_a\nonly left";
        let right = "line 1\nrole: user_b\nonly right\nextra line";
        let diff = compute_diff(DiffMode::Lines, left, right, false);
        let summary = summarize_diff(&diff);
        assert_eq!(summary.unchanged, 1);
        assert_eq!(summary.removed, 2);
        assert_eq!(summary.added, 3);
        assert_eq!(summary.changed, 2);
        assert_eq!(summary.unit, "lines");

        let ws_diff = compute_diff(DiffMode::Lines, "a   b\nc", "a b\nc", true);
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
        );
        let summary = summarize_diff(&diff);
        assert!(summary.added >= 2);
        assert!(summary.removed >= 1);
        assert!(summary.changed >= 1);
        assert_eq!(summary.unit, "words");
    }

    #[test]
    fn byte_diff_summary_and_masks_identify_changed_offsets() {
        let diff = compute_diff(DiffMode::Bytes, "ABCD", "ABXYD", false);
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
}
