//! The message list: a sticky head over a virtual list that builds only the rows in sight.
//! The rows are the analysis' own, held until the next load; a frame builds a row only for
//! each place the list shows.

use std::rc::Rc;

use weft::{Act, Align, Cx, El, KeyEvent, Role, ScrollState, col, list};

use domain::protocols::capture::Dir;

use super::model::{Analysis, Guess};
use crate::App;
use ui::{self, Held, grid};

fn cols<'a>(cx: &'a Cx) -> [grid::Col<'a>; 6] {
    [
        grid::Col::num("#", 56.0),
        grid::Col::text(cx.text("ui.time"), 88.0).drops(3),
        grid::Col::text(cx.text("dynamic_re.protocols.way"), 88.0).drops(1),
        grid::Col::fill(cx.text("dynamic_re.protocols.endpoints"), 160.0).drops(2),
        grid::Col::num(cx.text("dynamic_re.protocols.bytes"), 64.0),
        grid::Col::text(cx.text("dynamic_re.protocols.framing_guess"), 112.0),
    ]
}

fn dir_key(dir: Dir) -> &'static str {
    match dir {
        Dir::Forward => "dynamic_re.protocols.to_server",
        Dir::Reverse => "dynamic_re.protocols.to_client",
    }
}

fn guess_word<'a>(cx: &'a Cx, guess: Guess) -> &'a str {
    match guess {
        Guess::Known(name) => name,
        Guess::Segment => cx.text("dynamic_re.protocols.segment"),
        Guess::LengthPrefix => cx.text("dynamic_re.protocols.length_prefix"),
        Guess::Delimited => cx.text("dynamic_re.protocols.delimited"),
        Guess::Fixed => cx.text("dynamic_re.protocols.fixed_size"),
    }
}

const KEY: &str = "protocols-messages";
const ROW_KEY: &str = "protocols-message-";

/// The messages of `analysis`, virtual.
pub(super) fn messages(app: &App, cx: &Cx, analysis: &Rc<Held<Analysis>>, width: f32) -> El<App> {
    let ink = grid::Ink::of(cx.theme());
    let row_h = ink.row_h;
    let count = analysis.rows.len();
    let chosen = app.dynamic_re.protocols.selected;
    let table_w = width;
    let rows_a = Rc::clone(analysis);
    let mut grid = list(
        KEY,
        count + 1,
        |i| match i.checked_sub(1) {
            Some(r) => format!("{ROW_KEY}{r}"),
            None => format!("{KEY}:head"),
        },
        move |s: &App, cx: &Cx, i| {
            let ink = grid::Ink::of(cx.theme());
            let cols = cols(cx);
            let table = grid::Table::new(&ink, &cols).fit(table_w);
            let Some(r) = i.checked_sub(1) else {
                return table.head();
            };
            let Some(row) = rows_a.rows.get(r) else {
                return table.head();
            };
            let tone = match row.dir {
                Dir::Forward => ink.body,
                Dir::Reverse => ink.muted,
            };
            table
                .row(
                    s.dynamic_re.protocols.selected == Some(r),
                    vec![
                        Some(grid::figure(&ink, (r + 1).to_string())),
                        Some(grid::mono(&ink, row.time.clone(), ink.muted)),
                        Some(grid::words(
                            &ink,
                            cx.text(dir_key(row.dir)).to_string(),
                            tone,
                        )),
                        Some(grid::mono(&ink, row.flow.clone(), ink.body)),
                        Some(grid::figure(&ink, row.len.to_string())),
                        Some(grid::words(
                            &ink,
                            guess_word(cx, row.guess).to_string(),
                            ink.muted,
                        )),
                    ],
                )
                .key(format!("{ROW_KEY}{r}"))
                .on_press(move |s: &mut App| super::select_message(s, r))
        },
    )
    .role(Role::Grid)
    .label(cx.text("dynamic_re.protocols.messages"))
    .a11y_grid(count + 1, 6)
    .estimate(move |_| row_h)
    .sticky_header_rows(1, |_| 0)
    .w_full()
    .h_full()
    .scroll()
    .hide_bar_x()
    .hide_bar_y()
    .focusable()
    .focus_ring(cx.theme().colors.focus_ring)
    .on_key_with(move |s: &mut App, a: &mut Act, ev: &KeyEvent| on_key(s, a, count, ev, row_h))
    .on_scroll_with(move |_: &mut App, a: &mut Act, st: ScrollState| {
        if !ui::track(KEY, &st) {
            a.view_unchanged();
        }
    });
    if let Some(r) = chosen {
        grid = grid.active_descendant(format!("{ROW_KEY}{r}"));
    }
    col().w_full().h_full().child(grid).children(ui::fades_over(
        cx,
        KEY,
        ui::Surface::Island,
        row_h,
    ))
}

fn on_key(app: &mut App, act: &mut Act, count: usize, ev: &KeyEvent, row_h: f32) -> bool {
    let m = ev.mods;
    if count == 0 || m.alt || m.shift {
        act.view_unchanged();
        return false;
    }
    let at = app.dynamic_re.protocols.selected;
    let page = grid::page_rows(KEY, row_h, row_h);
    let Some(to) = grid::nav_target(ev, at, count, page) else {
        act.view_unchanged();
        return false;
    };
    if at == Some(to) {
        act.view_unchanged();
        return true;
    }
    super::select_message(app, to);
    act.scroll_to_row(KEY, to + 1, Align::Stretch);
    true
}
