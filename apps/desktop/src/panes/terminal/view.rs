//! The terminal's screen as the pane draws it: the scrollback and the grid as rows of styled
//! text, with each command's block on them: the native prompt bar (or a status line under a
//! block of a shell with its own prompt), a fold over long output, the reason a refused command
//! did not run, find matches and links.

use std::ops::Range;
use std::rc::Rc;

use weft::{
    Act, Align, Builtin, Cx, DragEvent, DragPhase, El, Family, Mods, Point, Role, ScrollState,
    WheelEvent, col, el, list, rich, row, span,
};

use super::Of;
use super::actions;
use super::blocks::{Block, Prompt};
use super::input::{INPUT_KEY, RESTART_KEY, input_field};
use super::keys::{Button, PointerKind};
use super::links::{self, Link};
use super::paint::{CursorLook, Decor, Paint};
use super::screen::{Ink, Line, line_text};
use super::session::{Input, resize_pty, write_bytes_to_pty};
use super::{TerminalTab, pty_grid, raw_mode};
use crate::App;
use crate::shell::find;
use ui::{self, FadeScroll, Tokens, space};

/// What one row of the console is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Item {
    /// A row of the scrollback or the grid, by absolute number.
    Row(u64),
    /// The native prompt's bar, in place of the prompt's first row.
    Bar { id: u64, abs: u64 },
    /// The status line under a block whose shell draws its own prompt.
    Foot { id: u64, abs: u64 },
    /// The placeholder of a block's folded output.
    Folded { id: u64, abs: u64 },
    /// Why a command line did not run.
    Refusal { id: u64, abs: u64 },
}

impl Item {
    /// The absolute row the item stands at or before.
    pub fn abs(self) -> u64 {
        match self {
            Item::Row(abs)
            | Item::Bar { abs, .. }
            | Item::Foot { abs, .. }
            | Item::Folded { abs, .. }
            | Item::Refusal { abs, .. } => abs,
        }
    }
}

/// The rows the console shows: every row of the scrollback and the grid, with the block
/// furniture between them and the output of folded blocks left out. `shown` is how many rows of
/// the grid are drawn. The block that hides row `reveal` (a find match) is not folded.
pub(super) fn items(tab: &TerminalTab, shown: u16, reveal: Option<u64>) -> Vec<Item> {
    let screen = &tab.screen;
    let first = screen.first_row();
    let total = screen.history_len() as u64 + u64::from(shown);
    let blocks = screen.blocks().list();
    if blocks.is_empty() {
        return (first..first + total).map(Item::Row).collect();
    }
    let native = tab.native_prompt();
    let cursor = screen.cursor_row();
    // Items that stand before a row, in row order: what a block adds around its rows.
    let mut before: Vec<(u64, Item)> = Vec::new();
    let mut bars: Vec<(u64, u64)> = Vec::new();
    let mut hidden: Vec<(Range<u64>, u64)> = Vec::new();
    for b in blocks {
        if native {
            bars.push((b.start, b.id));
        }
        if let Some(r) = b
            .hidden()
            .filter(|r| !reveal.is_some_and(|a| r.contains(&a)))
        {
            hidden.push((r, b.id));
        }
        if b.refused.is_some() {
            let abs = b.end.unwrap_or(cursor);
            before.push((abs, Item::Refusal { id: b.id, abs }));
        } else if !native && b.finished() && foot_shown(b) {
            let abs = b.end.unwrap_or(cursor);
            before.push((abs, Item::Foot { id: b.id, abs }));
        }
    }
    before.sort_by_key(|(abs, _)| *abs);
    let mut out = Vec::with_capacity((total as usize) + before.len() + bars.len());
    let (mut bi, mut ri, mut hi) = (0, 0, 0);
    for abs in first..first + total {
        while bi < before.len() && before[bi].0 <= abs {
            out.push(before[bi].1);
            bi += 1;
        }
        while hi < hidden.len() && hidden[hi].0.end <= abs {
            hi += 1;
        }
        if let Some((range, id)) = hidden.get(hi)
            && range.contains(&abs)
        {
            if abs == range.start {
                out.push(Item::Folded { id: *id, abs });
            }
            continue;
        }
        // Two blocks can begin on one row (a refused line, then the prompt drawn again over
        // it): the later one is the prompt now.
        while ri < bars.len()
            && (bars[ri].0 < abs || bars.get(ri + 1).is_some_and(|n| n.0 == bars[ri].0))
        {
            ri += 1;
        }
        match bars.get(ri) {
            Some((at, id)) if *at == abs => out.push(Item::Bar { id: *id, abs }),
            _ => out.push(Item::Row(abs)),
        }
    }
    out.extend(before[bi..].iter().map(|(_, item)| *item));
    out
}

/// A block of a shell with its own prompt gets a status line when something is worth saying:
/// it failed, or it has output long enough to fold.
fn foot_shown(b: &Block) -> bool {
    b.status != Some(0) || b.can_fold() || b.folded
}

/// The index of the first item at or after absolute row `abs`.
pub(super) fn item_at(items: &[Item], abs: u64) -> usize {
    items
        .partition_point(|i| i.abs() < abs)
        .min(items.len().saturating_sub(1))
}

fn item_key(of: Of, item: Item, first_screen: u64) -> String {
    let key = match item {
        Item::Row(abs) if abs < first_screen => format!("terminal-history-{abs}"),
        Item::Row(abs) => format!("terminal-screen-{}", abs - first_screen),
        Item::Bar { id, .. } => format!("terminal-block-{id}-bar"),
        Item::Foot { id, .. } => format!("terminal-block-{id}-foot"),
        Item::Folded { id, .. } => format!("terminal-block-{id}-folded"),
        Item::Refusal { id, .. } => format!("terminal-block-{id}-refused"),
    };
    of.key(&key)
}

/// How long a command took, as a person reads it.
pub(super) fn duration_text(ms: u64) -> String {
    match ms {
        0..=999 => format!("{ms} ms"),
        1_000..=59_999 => format!("{:.1} s", ms as f64 / 1000.0),
        _ => crate::i18n::format(
            "terminal.minutes_seconds",
            &[("min", &(ms / 60_000)), ("sec", &(ms % 60_000 / 1000))],
        ),
    }
}

/// The folder as the prompt shows it: the home folder as `~`.
pub(super) fn short_dir(prompt: &Prompt) -> String {
    match prompt.home.as_deref().filter(|h| !h.is_empty()) {
        Some(home) if prompt.cwd == home => "~".into(),
        Some(home) if prompt.cwd.starts_with(&format!("{home}/")) => {
            format!("~{}", &prompt.cwd[home.len()..])
        }
        _ => prompt.cwd.clone(),
    }
}

/// The session's screen: its scrollback, then the grid with the cursor, in a scroll view that
/// keeps to its end.
pub(super) fn build_console(
    cx: &Cx,
    app: &App,
    of: Of,
    tab: &TerminalTab,
    text_delta: i8,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let running = tab.life == super::Life::Running;
    let focused = cx.is_focused(&of.key(INPUT_KEY));
    let cursor = match (running, focused) {
        (false, _) => None,
        (true, true) => Some(CursorLook::Block),
        (true, false) => Some(CursorLook::Outline),
    };
    let paint = Paint::of(t, &tk, cursor, tab.screen.size().0, text_delta);
    let (pad_x, pad_y) = (tk.inset, tk.block);
    let (cols, rows) = tab.screen.size();
    let first_screen = tab.screen.first_screen_row();
    let first_row = tab.screen.first_row();
    // A shell that ended keeps its grid at the size it last had, which may be taller than the
    // view now: its blank rows at the foot would push the last screen out of a view that keeps
    // to the end, so only the rows down to the last one written are drawn.
    let shown = tab.shown_rows();
    // Find marks the pane its bar is open in.
    let marks = find::marks(app, crate::panes::Pane::Terminal, 0)
        .filter(|_| of.0 == find::instance(app))
        .map(Rc::new);
    let line_ranges: Option<Rc<[Range<usize>]>> = marks.as_ref().map(|_| {
        let screen = &tab.screen;
        let n = screen.history_len() as u64 + u64::from(rows);
        ui::line_ranges(
            (first_row..first_row + n).map(|abs| screen.row_text(abs).map_or(0, |t| t.len())),
        )
        .into()
    });
    // The current find match's row stays in view even when its block is folded.
    let reveal = marks
        .as_ref()
        .zip(line_ranges.as_ref())
        .and_then(|(m, lines)| {
            let at = m.ranges.get(m.current?)?.start;
            Some(first_row + lines.partition_point(|l| l.end <= at) as u64)
        });
    let items: Rc<[Item]> = items(tab, shown, reveal).into();
    let sid = tab.id.clone();
    let sid_text = tab.id.clone();
    let grid_sid = tab.id.clone();
    let native = tab.native_prompt();
    let items_row = Rc::clone(&items);
    let items_text = Rc::clone(&items);
    let items_key = Rc::clone(&items);

    let lines = list(
        of.key("terminal-lines"),
        items.len(),
        move |i| item_key(of, items_key[i], first_screen),
        move |app: &App, cx: &Cx, i| {
            let Some(tab) = app.terminal.tab_by_id(&sid) else {
                return row().h(paint.line_h);
            };
            let item = items_row[i];
            let key = item_key(of, item, tab.screen.first_screen_row());
            // A row keeps its own height: the list's box is the sum of what it knows of its
            // rows (a bar is taller than the estimate until it is measured), and a row that
            // shrinks to fit it would be measured short.
            let built = match item {
                Item::Row(abs) => cell_row(
                    tab,
                    &paint,
                    abs,
                    key,
                    native,
                    marks.as_deref(),
                    line_ranges.as_deref(),
                    first_row,
                ),
                Item::Bar { id, .. } => bar_row(cx, of, tab, &paint, id, key, i == 0),
                Item::Foot { id, .. } => foot_row(cx, of, tab, &paint, id, key, i == 0),
                Item::Folded { id, .. } => folded_row(cx, tab, id, key),
                Item::Refusal { id, .. } => refusal_row(cx, of, tab, &paint, id, key),
            };
            built.shrink(0.0)
        },
    )
    .estimate(move |_| paint.line_h)
    .row_text(move |app: &App, i| {
        let Some(tab) = app.terminal.tab_by_id(&sid_text) else {
            return String::new();
        };
        match items_text[i] {
            Item::Row(abs) => tab.screen.row_text(abs).unwrap_or_default(),
            Item::Refusal { id, .. } => tab
                .screen
                .blocks()
                .get(id)
                .and_then(|b| b.refused.as_ref())
                .map(|r| crate::i18n::format("terminal.not_run", &[("what", &r.reason)]))
                .unwrap_or_default(),
            _ => String::new(),
        }
    })
    .w_full()
    .selectable();
    // A program that holds the terminal and asked for the mouse gets the pointer; otherwise a
    // drag selects text, a click on a link opens it and the wheel scrolls the scrollback.
    let raw = raw_mode(tab);
    let mouse_on = raw && tab.screen.mouse().0 != vt100::MouseProtocolMode::None;
    let (cell_w, line_h) = (paint.cell_w, paint.line_h);
    let link_sid = tab.id.clone();
    let lines = if mouse_on {
        mouse_reports(lines, of, &tab.id, cell_w, line_h)
    } else {
        // A press and release in one place on a link opens it, and a finished selection is
        // copied when the setting says so. (A press handler would take the press from the
        // text selection, so this hears the drag every press starts.)
        lines.on_drag_with(
            move |app: &mut App, act: &mut Act, e: DragEvent| match e.phase {
                DragPhase::Start => {
                    act.focus(of.key(if running { INPUT_KEY } else { RESTART_KEY }))
                }
                DragPhase::End => {
                    if e.dx.abs() > 3.0 || e.dy.abs() > 3.0 {
                        actions::selection_finished(app, act);
                    } else if !raw {
                        actions::click_at(app, act, &link_sid, e.at, cell_w, line_h);
                    }
                }
                DragPhase::Move => {}
            },
        )
    };

    // The input method's field hangs from a box of no size at the cursor: laid over the rows,
    // it is not one of them. It stays empty: every key, text and paste goes to the shell.
    let field = running.then(|| {
        let (crow, ccol) = tab.screen.cursor_position();
        let top = pad_y + cursor_y(&items, first_screen + u64::from(crow), &paint)
            - (tk.control_h - paint.line_h) / 2.0;
        let left = pad_x + f32::from(ccol) * paint.cell_w;
        let w = f32::from(cols.saturating_sub(ccol).max(1)) * paint.cell_w;
        weft::el()
            .key(of.key("terminal-cursor"))
            .absolute()
            .left(left)
            .top(top.max(0.0))
            .w(0.0)
            .h(0.0)
            .child(
                input_field(cx, of, tab, paint.size)
                    .absolute()
                    .left(0.0)
                    .top(0.0)
                    .w(w)
                    .h(tk.control_h),
            )
    });

    let label = match &tab.proxy_url {
        Some(proxy) => cx.format(
            "terminal.console_through",
            &[
                ("title", &tab.title),
                ("dir", &tab.working_dir),
                ("proxy", &proxy),
            ],
        ),
        None => cx.format(
            "terminal.console",
            &[("title", &tab.title), ("dir", &tab.working_dir)],
        ),
    };
    col()
        .key(of.key("terminal-console"))
        .role(Role::Region)
        .label(label)
        .w_full()
        .grow(1.0)
        .h(0.0)
        .align(Align::Start)
        .stick_to_end()
        .fade_scroll_y(cx, &of.key("terminal-scroll"), ui::Surface::Well)
        .on_scroll(move |app: &mut App, s: ScrollState| {
            let grid = pty_grid(s.viewport.w, s.viewport.h, cell_w, line_h, pad_x, pad_y);
            resize_pty(app, &grid_sid, grid);
        })
        // The button going down anywhere on the console gives the keys to the terminal, or,
        // after the shell ended, the focus to Restart (so the pane takes the focus too).
        .on_drag_with(move |_: &mut App, act: &mut Act, e: DragEvent| {
            if e.phase == DragPhase::Start {
                act.focus(of.key(if running { INPUT_KEY } else { RESTART_KEY }));
            }
        })
        .pad_xy(pad_x, pad_y)
        .child(lines)
        .children(field)
}

/// How far below the top of the rows' box row `abs` is, when rows between are not all one
/// line high (a bar is taller than a line). Rows are measured as they are built, so this is the
/// layout's guess until they are; the field only needs to be near the cursor.
fn cursor_y(items: &[Item], abs: u64, paint: &Paint) -> f32 {
    let at = items.partition_point(|i| match i {
        Item::Row(a) => *a < abs,
        other => other.abs() <= abs,
    });
    items[..at]
        .iter()
        .map(|i| match i {
            Item::Row(_) => paint.line_h,
            Item::Bar { .. } | Item::Foot { .. } => BAR_H,
            Item::Folded { .. } | Item::Refusal { .. } => FURNITURE_H,
        })
        .sum()
}

/// The height of a native prompt bar and of a block's status line, its hairline included: room
/// for a 32 px button with 4 px either side, so the buttons never touch the hairline.
const BAR_H: f32 = 41.0;
/// The height of a fold placeholder and of a refusal's line (it grows with its words).
const FURNITURE_H: f32 = BAR_H + 7.0;

/// A row of the screen or the scrollback.
#[allow(clippy::too_many_arguments)]
fn cell_row(
    tab: &TerminalTab,
    paint: &Paint,
    abs: u64,
    key: String,
    native: bool,
    marks: Option<&ui::Marks>,
    ranges: Option<&[Range<usize>]>,
    first_row: u64,
) -> El<App> {
    let screen = &tab.screen;
    let hist = screen.history_len() as u64;
    let at = abs.saturating_sub(screen.first_row());
    let line: Line = if at < hist {
        match screen.history_line(at as usize) {
            Some(l) => l.clone(),
            None => return row().h(paint.line_h),
        }
    } else {
        let r = (at - hist) as u16;
        let col = screen.cursor().filter(|(cr, _)| *cr == r).map(|(_, c)| c);
        screen.line(r, col)
    };
    let text = line_text(&line);
    let mut decor = Decor::default();
    if !text.is_empty() {
        decor.links = links::find(&text).into_iter().map(|l| l.range).collect();
    }
    if let (Some(marks), Some(ranges)) = (marks, ranges)
        && let Some(range) = ranges.get((abs - first_row) as usize)
    {
        decor.marks = marks.within(range.clone());
    }
    if native {
        decor.glyph = prompt_glyph(tab, abs);
    }
    paint.line(&line, key, &decor)
}

/// The native prompt's character on the command line's first row: green, or red after a failure.
fn prompt_glyph(tab: &TerminalTab, abs: u64) -> Option<(char, Ink)> {
    let block = tab.screen.blocks().at(abs)?;
    (block.input.map(|(r, _)| r) == Some(abs)).then(|| {
        let failed = block.prompt.as_ref().is_some_and(|p| p.status != 0);
        // The status a prompt carries after a refused line says nothing about a command: no
        // colour claims it does.
        let list = tab.screen.blocks().list();
        let after_refusal = list
            .iter()
            .position(|b| b.id == block.id)
            .and_then(|i| list.get(i.checked_sub(1)?))
            .is_some_and(|b| b.refused.is_some());
        let ink = if after_refusal {
            Ink::Default
        } else {
            Ink::Index(if failed { 1 } else { 2 })
        };
        ('\u{276F}', ink)
    })
}

/// How a block ended, as the small status in its bar or line: the mark, the exit code of a
/// failure and the time.
fn status_chip(cx: &Cx, paint: &Paint, b: &Block, key: &str) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let words = |s: String, color| {
        rich([span(s).color(color)])
            .family(Family::Mono)
            .font_size(paint.size)
            .line_height(paint.line_h)
            .max_lines(1)
    };
    let mut chip = row()
        .key(key.to_string())
        .gap(tk.gap)
        .align(Align::Center)
        .shrink(0.0);
    match (b.finished(), b.status) {
        (true, Some(0)) | (true, None) => {
            chip = chip.child(
                weft::icon(Builtin::CircleCheck)
                    .size(paint.size)
                    .color(t.colors.success)
                    .el(),
            );
        }
        (true, Some(n)) => {
            chip = chip
                .child(
                    weft::icon(Builtin::CircleX)
                        .size(paint.size)
                        .color(t.colors.danger)
                        .el(),
                )
                .child(words(
                    cx.format("shell.footer.exit", &[("n", &n)]),
                    t.colors.danger,
                ));
        }
        (false, _) => {
            chip = chip.child(words(
                cx.text("shell.footer.command_running").into(),
                t.colors.text_muted,
            ));
        }
    }
    if let Some(ms) = b.duration_ms.filter(|_| b.finished()) {
        chip = chip.child(words(duration_text(ms), t.colors.text_muted));
    }
    chip
}

/// The actions on a block, shown while its row is reached: fold, copy the command, copy the
/// output, run it again.
fn block_actions(cx: &Cx, of: Of, tab: &TerminalTab, b: &Block) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let sid = tab.id.clone();
    let id = b.id;
    let button = |key: &str, label: &str, icon: Builtin, f: fn(&mut App, &mut Act, &str, u64)| {
        let sid = sid.clone();
        ui::icon_button(
            cx,
            &of.key(&format!("terminal-block-{id}-{key}")),
            label,
            icon,
        )
        .on_press(move |app: &mut App, act: &mut Act| f(app, act, &sid, id))
        .build(cx)
    };
    // Each action keeps its place, taken or not, so the status before them stands in one
    // column down the console.
    let gap = || el().size(tk.control_h, tk.control_h).shrink(0.0);
    let mut actions = row().gap(space::XS).align(Align::Center).shrink(0.0);
    if b.can_fold() || b.folded {
        actions = actions.child(button(
            "fold",
            cx.text(if b.folded {
                "terminal.show_output"
            } else {
                "terminal.fold_output"
            }),
            if b.folded {
                Builtin::ChevronRight
            } else {
                Builtin::ChevronDown
            },
            actions::toggle_fold,
        ));
    } else {
        actions = actions.child(gap());
    }
    if b.finished() || b.running() {
        actions = actions.child(button(
            "copy-command",
            cx.text("terminal.copy_command"),
            Builtin::Copy,
            actions::copy_command,
        ));
    } else {
        actions = actions.child(gap());
    }
    if b.finished() && b.output_rows() > 0 {
        actions = actions.child(button(
            "copy-output",
            cx.text("terminal.copy_output"),
            Builtin::Clipboard,
            actions::copy_output,
        ));
    } else {
        actions = actions.child(gap());
    }
    if b.finished() {
        actions = actions.child(button(
            "rerun",
            cx.text("terminal.rerun"),
            Builtin::RotateCcw,
            actions::rerun,
        ));
    } else {
        actions = actions.child(gap());
    }
    actions.show_on_hover()
}

/// The native prompt's bar: the folder and branch, and for a block that ran, how it ended.
fn bar_row(
    cx: &Cx,
    of: Of,
    tab: &TerminalTab,
    paint: &Paint,
    id: u64,
    key: String,
    top: bool,
) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(b) = tab.screen.blocks().get(id) else {
        return row().h(BAR_H);
    };
    let mut bar = row().gap(tk.gap).align(Align::Center);
    if let Some(p) = &b.prompt {
        let mono = |s: String, color, strong: bool| {
            rich([span(s).color(color).weight(if strong {
                ui::tokens::SEMIBOLD
            } else {
                ui::tokens::REGULAR
            })])
            .family(Family::Mono)
            .font_size(paint.size)
            .line_height(paint.line_h)
            .max_lines(1)
            .shrink(0.0)
        };
        let dir = short_dir(p);
        // The folder gives way first when the pane is narrow, and says so in a tooltip. A
        // prompt that never named a folder has no slot for one.
        if !dir.is_empty() {
            bar = bar.child(
                mono(dir.clone(), t.colors.text_strong, true)
                    .shrink(1.0)
                    .min_w(0.0)
                    .tooltip(dir),
            );
        }
        if let Some(git) = &p.git {
            let dirty = if git.dirty == Some(true) { "*" } else { "" };
            bar = bar
                .child(
                    weft::icon(Builtin::GitFork)
                        .size(paint.size)
                        .color(t.colors.text_muted)
                        .el(),
                )
                .child(mono(
                    format!("{}{dirty}", git.branch),
                    t.colors.text_muted,
                    false,
                ));
        }
        if let Some(venv) = &p.venv {
            bar = bar.child(mono(venv.clone(), t.colors.text_muted, false));
        }
        if let Some(node) = &p.node {
            bar = bar.child(mono(format!("node {node}"), t.colors.text_muted, false));
        }
        if p.jobs > 0 {
            bar = bar.child(mono(
                cx.plural("terminal.jobs", p.jobs as f64, &[]),
                t.colors.text_muted,
                false,
            ));
        }
    }
    bar = bar.child(row().grow(1.0).min_w(0.0));
    if b.refused.is_some() {
        bar = bar.child(
            row()
                .key(of.key(&format!("terminal-block-{id}-status")))
                .gap(tk.gap)
                .align(Align::Center)
                .shrink(0.0)
                .child(
                    weft::icon(Builtin::CircleX)
                        .size(paint.size)
                        .color(t.colors.danger)
                        .el(),
                )
                .child(
                    rich([span(cx.text("terminal.refused").to_string()).color(t.colors.danger)])
                        .family(Family::Mono)
                        .font_size(paint.size)
                        .line_height(paint.line_h)
                        .max_lines(1),
                ),
        );
        // It has no actions: their room stays empty, so its status stands with the others'.
        bar = bar.child(
            el().size(4.0 * tk.control_h + 3.0 * space::XS, tk.control_h)
                .shrink(0.0),
        );
    }
    // A shell that ended mid-command is not running it.
    else if b.finished() || (b.running() && tab.life == super::Life::Running) {
        bar = bar.child(status_chip(
            cx,
            paint,
            b,
            &of.key(&format!("terminal-block-{id}-status")),
        ));
        bar = bar.child(block_actions(cx, of, tab, b));
    }
    head(cx, key, "Prompt", top, bar)
}

/// The head of a block: a hairline over a tinted strip, as wide as the console, with the bar's
/// words inset like the rows'. A block is a region under its hairline, not a box. The first
/// row of the console has none: the island's own rule is right above it.
fn head(cx: &Cx, key: String, label: &str, top: bool, content: El<App>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    col()
        .key(key)
        .role(Role::Group)
        .label(label)
        .h(BAR_H)
        .margin_xy(-tk.inset, 0.0)
        .child(
            row()
                .w_full()
                .h(if top { 0.0 } else { 1.0 })
                .fill(ui::color::hairline(t))
                .radius(0.0),
        )
        .child(
            content
                .w_full()
                .grow(1.0)
                .min_h(0.0)
                .pad_xy(tk.inset, 0.0)
                .fill(ui::color::strip(t))
                .radius(0.0),
        )
}

/// The status line under a block of a shell that draws its own prompt.
fn foot_row(
    cx: &Cx,
    of: Of,
    tab: &TerminalTab,
    paint: &Paint,
    id: u64,
    key: String,
    top: bool,
) -> El<App> {
    let tk = Tokens::of(cx.theme());
    let Some(b) = tab.screen.blocks().get(id) else {
        return row().h(BAR_H);
    };
    head(
        cx,
        key,
        cx.text("terminal.command_result"),
        top,
        row()
            .gap(tk.gap)
            .align(Align::Center)
            .child(status_chip(
                cx,
                paint,
                b,
                &of.key(&format!("terminal-block-{id}-status")),
            ))
            .child(row().grow(1.0).min_w(0.0))
            .child(block_actions(cx, of, tab, b)),
    )
}

/// What stands where a block's output was folded away.
fn folded_row(cx: &Cx, tab: &TerminalTab, id: u64, key: String) -> El<App> {
    let Some(b) = tab.screen.blocks().get(id) else {
        return row().h(BAR_H);
    };
    let n = b.output_rows();
    let sid = tab.id.clone();
    // The list gives the row the key, so the row takes the press; the button inside is what shows.
    let show =
        |sid: String| move |app: &mut App, act: &mut Act| actions::toggle_fold(app, act, &sid, id);
    row()
        .w_full()
        .h(FURNITURE_H)
        .align(Align::Center)
        .on_press_with(show(sid.clone()))
        .child(
            ui::button(
                cx,
                &format!("{key}:show"),
                &cx.plural("terminal.lines_hidden", n as f64, &[]),
                ui::Kind::Quiet,
            )
            .icon(Builtin::ChevronRight)
            .on_press(show(sid))
            .build(cx),
        )
}

/// A refusal's reason as the console says it: without the words the line over it already
/// has, and without the marks around a program's name.
fn plain_reason(reason: &str) -> String {
    let said = reason
        .strip_prefix("Blocked by policy: ")
        .unwrap_or(reason)
        .replace(" is forbidden by policy", " is not allowed")
        .replace('`', "");
    let mut chars = said.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().chain(chars).collect(),
        None => said,
    }
}

/// Why a command line did not run: it was refused and never reached the shell.
fn refusal_row(cx: &Cx, of: Of, tab: &TerminalTab, paint: &Paint, id: u64, key: String) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let Some(why) = tab.screen.blocks().get(id).and_then(|b| b.refused.as_ref()) else {
        return row().h(BAR_H);
    };
    let reason = plain_reason(&why.reason);
    let mono = |words: String, color| {
        rich([span(words).color(color)])
            .family(Family::Mono)
            .font_size(paint.size)
            .line_height(paint.line_h)
    };
    row()
        .key(key)
        .role(Role::Alert)
        .label(cx.format(
            "terminal.not_run_why",
            &[("command", &why.command), ("reason", &reason)],
        ))
        .w_full()
        .min_h(BAR_H)
        .gap(tk.gap)
        .align(Align::Start)
        .child(
            weft::icon(Builtin::CircleX)
                .size(paint.size)
                .color(t.colors.danger)
                .el(),
        )
        .child(
            col()
                .key(of.key(&format!("terminal-block-{id}-refused-text")))
                .grow(1.0)
                .min_w(0.0)
                .child(mono(
                    format!("\u{276F} {}", why.command),
                    t.colors.text_body,
                ))
                .child(
                    rich([span(cx.text("terminal.check_refused").to_string())
                        .color(t.colors.danger)
                        .weight(ui::tokens::SEMIBOLD)])
                    .family(Family::Mono)
                    .font_size(paint.size)
                    .line_height(paint.line_h),
                )
                .child(mono(reason, t.colors.text_muted)),
        )
}

/// `lines` (the rows' box) reporting the pointer to the program in session `sid`: the primary
/// button's press, drag and release, the wheel, the pointer moving, and a secondary click (as
/// the right button going down and up where the pointer last was).
fn mouse_reports(lines: El<App>, of: Of, sid: &str, cell_w: f32, line_h: f32) -> El<App> {
    let (drag_sid, move_sid, wheel_sid, menu_sid) = (
        sid.to_string(),
        sid.to_string(),
        sid.to_string(),
        sid.to_string(),
    );
    lines
        .on_drag_with(move |app: &mut App, act: &mut Act, e: DragEvent| {
            act.focus(of.key(INPUT_KEY));
            let Some(tab) = app.terminal.tab_by_id_mut(&drag_sid) else {
                return;
            };
            let cell = tab.cell_at(e.at, cell_w, line_h);
            let kind = match e.phase {
                DragPhase::Start => PointerKind::Press(Button::Left),
                DragPhase::Move => PointerKind::Motion(Some(Button::Left)),
                DragPhase::End => PointerKind::Release(Button::Left),
            };
            if let Some(bytes) = tab.pointer_report(kind, cell, Mods::default()) {
                write_bytes_to_pty(app, &drag_sid, bytes, Input::Reports);
            }
        })
        .on_pointer_move_with(move |app: &mut App, _: &mut Act, at: Point| {
            let Some(tab) = app.terminal.tab_by_id_mut(&move_sid) else {
                return;
            };
            // While the button is held the drag reports the motion.
            if tab.mouse.held.is_some() {
                return;
            }
            let cell = tab.cell_at(at, cell_w, line_h);
            if let Some(bytes) =
                tab.pointer_report(PointerKind::Motion(None), cell, Mods::default())
            {
                write_bytes_to_pty(app, &move_sid, bytes, Input::Reports);
            }
        })
        .on_wheel_with(move |app: &mut App, _: &mut Act, e: WheelEvent| {
            let Some(tab) = app.terminal.tab_by_id_mut(&wheel_sid) else {
                return;
            };
            let cell = tab.cell_at(e.at, cell_w, line_h);
            let bytes = tab.wheel_reports(e.dy, cell, e.mods, line_h);
            if !bytes.is_empty() {
                write_bytes_to_pty(app, &wheel_sid, bytes, Input::Reports);
            }
        })
        .on_context_menu_with(move |app: &mut App, _: &mut Act, e: weft::ContextEvent| {
            if e.keyboard {
                return;
            }
            let Some(tab) = app.terminal.tab_by_id_mut(&menu_sid) else {
                return;
            };
            let cell = tab.mouse.last.unwrap_or((0, 0));
            let mut bytes = Vec::new();
            for kind in [
                PointerKind::Press(Button::Right),
                PointerKind::Release(Button::Right),
            ] {
                bytes.extend(
                    tab.pointer_report(kind, cell, Mods::default())
                        .unwrap_or_default(),
                );
            }
            if !bytes.is_empty() {
                write_bytes_to_pty(app, &menu_sid, bytes, Input::Reports);
            }
        })
}

/// The link under a point of the rows' box, if any: used by clicks.
pub(super) fn link_under(
    tab: &TerminalTab,
    at: Point,
    cell_w: f32,
    line_h: f32,
) -> Option<links::Target> {
    // Rows are line_h high except the block furniture, so a click is looked up through the
    // item list the console was built from.
    let items = items(tab, tab.shown_rows(), None);
    let paint_h = |i: &Item| match i {
        Item::Row(_) => line_h,
        Item::Bar { .. } | Item::Foot { .. } => BAR_H,
        Item::Folded { .. } | Item::Refusal { .. } => FURNITURE_H,
    };
    let mut y = 0.0;
    for item in &items {
        let h = paint_h(item);
        if at.y < y + h {
            let Item::Row(abs) = item else {
                return None;
            };
            let text = tab.screen.row_text(*abs)?;
            let col = (at.x / cell_w).floor().max(0.0) as usize;
            // Rows of one-cell characters: a column is a character.
            let byte = text.char_indices().nth(col).map(|(b, _)| b)?;
            let found: Vec<Link> = links::find(&text);
            return links::at(&found, byte).map(|l| l.target.clone());
        }
        y += h;
    }
    None
}
