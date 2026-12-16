//! Penta's design system: the tokens, the text roles and the components every pane is built
//! from. A pane picks a component and a role; it never writes a size, a gap, a radius, a
//! weight or a colour of its own (data colours, `theme::method_color` and the like, aside).
//!
//! # The system
//!
//! - **Type** ([`text`]): sans for the interface, mono only for data. caption 11, label 12,
//!   body 13, title 15, heading 17, display 22 (a Settings page's title only); weights 400 and
//!   600. Table heads, chips, tags and tabs are `label`, sentence case, never bold. Figures that
//!   compare are [`text::figure`]: right-aligned mono, tabular.
//! - **Space** ([`space`], [`Tokens`]): 2, 4, 8, 12, 16, 24, 40. Every row of a pane starts on
//!   `inset` (16) from the island's edge; `gap` (8) between controls and between toolbar rows;
//!   `block` (12) between blocks; a hairline ([`divider`]) between regions.
//! - **Controls** ([`controls`]): one height in a pane body (`control_h`, 32), 28 in the top
//!   bar and an island's header, tags 20, icons 16. One [`Kind::Primary`] per pane: Send,
//!   Forward, Save. Everything else is `Quiet` or `Ghost`.
//! - **Parts** ([`part`]): a pane is made of parts. Each has a tinted title strip, a body, and
//!   its content on a [`color::well`] with the control radius and a 1 px line. Adjacent parts
//!   are told apart by a hairline (Lines, the default) or by a gap between filled, radiused
//!   surfaces (Surfaces): Settings › Appearance › Parts, read from the theme as
//!   [`Tokens::parts`]. A pane never draws a strip, a grey fill, a radius or a split line
//!   itself.
//! - **Surfaces** ([`color`]): page → island (1 px line, radius 10) → part → well. No box
//!   inside a well, no card in a card, no outer border round a grid.
//! - **Accent**: the primary action, the selection ([`color::selection`]: the active tab, a
//!   selected row, the page in a nav) and focus. Nothing else.
//! - **Copy**: plain sentence case, a real "…"; no middle dots, decorative dots or emoji.
//! - **Density and font size** come from Appearance through the theme: `Tokens::of(theme)`
//!   is the metrics for both, so a component reads nothing else.
//!
//! # Laying out a pane
//!
//! A pane is a column of regions, each region a [`section_header`] or a [`toolbar`] over its
//! content, hairlines between them. Measure the pane once with [`App::pane_size`] and
//! [`App::pane_width`] and pick the layout by [`Size`], never by a width of your own.
//!
//! **A toolbar** is one row and never wraps. Give each item its width ([`control_w`] estimates
//! a button's) and, when it may leave, a priority and the menu entry it becomes in "More". The
//! standard ends are Filter and Table settings, each opening a [`popover_panel`]; actions on
//! the whole list go in "More" (`Toolbar::more`), never in a second row (History's toolbar):
//!
//! ```ignore
//! ui::toolbar("history-search-row", width)
//!     .start(Item::new(search_field(app, cx, search_w, wide), search_w))
//!     .start(Item::new(chip, w).fold(1, MenuOption::new("2xx").checked(on).on_press(f)))
//!     .end(Item::new(count, count_w))
//!     .filter(cx, "history-chip-filter", active, |s, on| set_panel(s, Panel::Filter, on), filter)
//!     .table_settings(cx, "history-chip-columns", |s, on| set_panel(s, Panel::Columns, on), cols)
//!     .more(MenuOption::new("Export HAR").icon(Builtin::Download).on_press(export))
//!     .build(app, cx)
//! ```
//!
//! **An island header's actions** (`panes::header_actions`) are a pane's few primary actions
//! on what is chosen (Send to Repeater, Refresh): 28 px [`chrome_button`]s with a tooltip,
//! after the sub-tabs. What acts on the list stays in the toolbar.
//!
//! **Scrolling** has no bar: a scroll view fades its edge where more lies beyond it, 22 px on a
//! list, 36 px on a strip, in the colour of the surface it scrolls on ([`Surface`]). The fades
//! never take a press and are drawn inside the view, so its clip and its popup hold them. Use
//! [`FadeScroll`] instead of `.scroll_y()`; a virtual grid with a
//! sticky header uses [`fades_over`]. The fades ride the view without running the app's view
//! as it scrolls; a view that sets its own `on_scroll` calls [`track`] in it and runs the view
//! when it says so.
//!
//! ```ignore
//! col().grow(1.0).h(0.0)
//!     .fade_scroll_y(cx, "notes-skill-editor-scroll", ui::Surface::Island)
//!     .pad_xy(tk.inset, tk.block)
//!     .child(body)
//! ```
//!
//! **Text** in a well: [`text_area`] is the one multi-line input, [`code_view`] the one
//! read-only text (both mono or not, no accent focus line, the words 12 px in).
//! Find's matches over a shown text are [`Marks`]; [`marked_spans`] paints them.
//!
//! **Forms** ([`form`]): `row` for a single-line control, `stacked` for a well, `section` round
//! a titled group of rows, `field` for a label over a control in an editor laid out by gaps.
//!
//! **Check controls** ([`checkbox`], [`switch`], [`radio_group`]): the only way a pane builds
//! one. Weft's own label is 15 px; these set the words in the 13 px body, make the row 32 px
//! high and the whole row the target. `tests/check_labels.rs` fails on one that is not.
//!
//! **Options** ([`option_list`]): a group of on/off options with a count, All and None, one or
//! two columns. Never a wrapping wall of checkboxes.
//!
//! **A section header** names a region and carries its view tabs at the end:
//!
//! ```ignore
//! ui::section_header(cx, "repeater-request-head", "Request", [
//!     ui::segmented("repeater-request-view", "Request view", ["Pretty", "Raw", "Hex"])
//!         .selected(Some(view))
//!         .on_select(set_view)
//!         .fold(size, open, set_open)
//!         .build(cx),
//! ])
//! ```
//!
//! **A table** is a [`grid::Table`] over one column model ([`grid::Col`]: words, figures, or a
//! column that fills; the columns that do not fit leave by their drop priority), with one
//! [`grid::Ink`] per frame; the first column's words land on the inset, so the table lines up
//! with the toolbar above it. `list` scrolls its rows under its head, `block` sits in a scroll
//! of its own:
//!
//! ```ignore
//! const COLS: [grid::Col<'static>; 2] = [grid::Col::fill("Name", 160.0), grid::Col::num("Size", 72.0)];
//! let table = grid::Table::new(&ink, &COLS);
//! let rows = items.iter().map(|i| table.row(i.id == chosen, vec![
//!     Some(grid::words(&ink, i.name.as_str(), ink.body)),
//!     Some(grid::figure(&ink, i.size.to_string())),
//! ])).collect();
//! table.list(cx, "notes-files", "notes-files-scroll", rows, None)
//! ```
//!
//! **Splits** are [`split`]: the caller passes the box it fills, lays its sides out from
//! `layout()`, then builds; the divider follows the pointer. **Region states** are
//! [`loading_state`], [`error_state`] and [`error_line`] (Try again, `<key>-retry`); a region
//! under its header is [`region`], a chosen row's words under a table a [`strip`].
//!
//! **An editor region** is a header over a well: no frame of its own, edge to edge under the
//! header's hairline, its first line of text on the inset.
//!
//! ```ignore
//! col().grow(1.0)
//!     .child(ui::section_header(cx, "repeater-response-head", "Response", tabs))
//!     .child(editor.fill(ui::color::well(t)).pad_xy(tk.inset, tk.block).grow(1.0))
//! ```
//!
//! A real one, Settings' Proxy listener row (`panes/settings.rs`): a label and its hint on the
//! left, the controls at the end, one primary.
//!
//! ```ignore
//! form::row(cx, "settings-row-listener", size, "Listener", "Where the proxy listens.", ui::controls(cx, [
//!     ui::select("settings-bind", "Proxy bind address").options(BINDS).selected(at)
//!         .open(open).on_open(set_open).on_choose(pick).build(cx),
//!     ui::field(cx, "settings-port", "Proxy port", port).build(cx).w(96.0),
//!     ui::button(cx, "settings-proxy-save", "Save", Kind::Primary).on_press(save).build(cx),
//! ]))
//! ```

pub mod bounded;
pub mod chart;
mod checks;
mod controls;
mod dialog;
pub mod form;
pub mod grid;
mod held;
mod layout;
pub mod listing;
mod options;
pub mod part;
#[cfg(test)]
mod perf;
mod popover;
#[cfg(test)]
mod popups;
mod scroll;
mod split;
mod tabs;
#[cfg(test)]
mod testing;
pub mod text;
mod time;
pub mod tokens;
pub mod tool;
mod wells;

pub use checks::{checkbox, radio_group, switch};
pub use controls::{
    IconBtn, Kind, button, button_row, chip_toggle, chrome_button, controls, field, icon_button,
    key_hint, pill_close_button, segmented, select, tag, wrap_toggle,
};
pub use dialog::dialog;
pub use held::{Held, memo_block};
pub use layout::{
    Item, MIN_WINDOW, code_editor, control_w, count_label, data_w, dialog_footer, divider,
    empty_state, error_line, error_state, fonts, loading_state, region, section_header, strip,
    strip_head, text_w, toolbar, vdivider,
};
pub use options::option_list;
pub use part::part;
pub use popover::{Column, dropdown, popover_panel, table_settings};
pub use scroll::{FadeScroll, Surface, fades_over, overflows_y, track, wheel};
pub use split::{Axis, DIVIDER, Split, SplitState, Splits, split};
pub use tabs::{subtab_bar, tab_cell, tab_strip, tab_words};
pub use time::{clock, clock_or, utc_stamp};
pub use tokens::{Parts, Tokens, color, space};
pub use wells::{
    Marks, bounded_text_area, code_view, line_ranges, marked_spans, marks_version, text_area,
    text_version,
};

use crate::App;
use crate::panes::Pane;

/// A pane's width class, from its own width (not the window's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Size {
    /// Under 560 px: one column, segments fold into menus, request over response.
    Compact,
    /// 560 to 959 px.
    Regular,
    /// 960 px and wider.
    Wide,
}

impl Size {
    pub fn of(width: f32) -> Size {
        if width < 560.0 {
            Size::Compact
        } else if width < 960.0 {
            Size::Regular
        } else {
            Size::Wide
        }
    }
}

impl App {
    /// The width of `pane`'s body in this frame (0 when it is not shown).
    pub fn pane_width(&self, cx: &weft::Cx, pane: Pane) -> f32 {
        crate::shell::pane_body_width(self, cx, pane).unwrap_or(0.0)
    }

    /// `pane`'s width class.
    pub fn pane_size(&self, cx: &weft::Cx, pane: Pane) -> Size {
        Size::of(self.pane_width(cx, pane))
    }

    /// The height of `pane`'s body under a one-row toolbar (0 when it is not
    /// shown): the span of a split that fills the rest of the pane.
    pub fn below_toolbar(&self, cx: &weft::Cx, pane: Pane) -> f32 {
        let tk = Tokens::of(cx.theme());
        let body_h = crate::shell::pane_body_size(self, cx, pane).map_or(0.0, |(_, h)| h);
        (body_h - tk.control_h - 2.0 * space::SM).max(0.0)
    }

    /// The box under a one-row toolbar in `pane` (width, height): the span of a split that
    /// fills the rest of the pane.
    pub fn body_span(&self, cx: &weft::Cx, pane: Pane) -> (f32, f32) {
        (self.pane_width(cx, pane), self.below_toolbar(cx, pane))
    }
}
