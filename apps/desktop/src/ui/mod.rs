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
//! - **Surfaces** ([`color`]): page → island (1 px line, radius 10) → hairline → tinted
//!   [`color::well`] for editors. No border or box inside an island, no card in a card, no
//!   outer border round a grid.
//! - **Accent**: the primary action, the selection ([`color::selection`]: the active tab, a
//!   selected row, the page in a nav) and focus. Nothing else.
//! - **Copy**: React's words, as they are (its eyebrows and " · " joins included); a real "…".
//! - **Density and font size** come from Appearance through the theme: `Tokens::of(theme)`
//!   is the metrics for both, so a component reads nothing else.
//!
//! # Laying out a pane
//!
//! A pane is a column of regions, each region a [`section_header`] or a [`toolbar`] over its
//! content, hairlines between them. Measure the pane once with [`App::pane_size`] and
//! [`App::pane_width`] and pick the layout by [`Size`], never by a width of your own.
//!
//! **A toolbar** never wraps. Give each item its width ([`control_w`] estimates a button's) and,
//! when it may leave, a priority and the menu entry it becomes in "More":
//!
//! ```ignore
//! let tb = ui::toolbar("history-toolbar", app.pane_width(cx, Pane::History))
//!     .start(Item::new(search, 320.0))
//!     .start(
//!         Item::new(ui::chip_toggle(cx, "history-scope", "In scope", on).build(cx),
//!                   ui::control_w(t, "In scope", false))
//!             .fold(1, MenuOption::new("In scope").checked(on).on_press(toggle_scope)),
//!     )
//!     .end(Item::new(ui::icon_button(cx, "history-columns", "Columns", Builtin::Columns)
//!         .build(cx), tk.control_h));
//! tb.build(app, cx)
//! ```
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
//! **A grid** builds its rows from [`grid`]'s pieces with one [`grid::Ink`] per frame; the
//! first column's words land on the inset, so the grid lines up with the toolbar above it:
//!
//! ```ignore
//! let ink = grid::Ink::of(t);
//! let cells = cols.iter().enumerate().map(|(d, c)| match c.numeric {
//!     true => grid::numeric_cell(&ink, d, c.w, c.value(row)),
//!     false => grid::cell(&ink, d, c.w, Some(grid::data(&ink, c.value(row), ink.body))),
//! });
//! grid::row_of(&ink, chosen, None, min_w, cells)
//! ```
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
//! setting(cx, size, "Listener", "Where the proxy listens. Port 0 picks a free one.", ui::controls(cx, [
//!     ui::select("settings-bind", "Proxy bind address").options(BINDS).selected(at)
//!         .open(open).on_open(set_open).on_choose(pick).build(cx),
//!     ui::field(cx, "settings-port", "Proxy port", port).build(cx).w(96.0),
//!     ui::button(cx, "settings-listener-save", "Save", Kind::Primary).on_press(save).build(cx),
//! ]))
//! ```

mod controls;
pub mod grid;
mod layout;
pub mod text;
pub mod tokens;

pub use controls::{
    Kind, button, chip_toggle, chrome_button, controls, field, icon_button, key_hint,
    labeled_field, pill_close_button, segmented, select, tag,
};
pub use layout::{
    Item, MIN_WINDOW, code_editor, data_w, divider, empty_state, fonts, section_header, text_w,
    toolbar, vdivider,
};
pub use tokens::{Tokens, color, space};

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
        crate::shell::pane_body_size(self, cx, pane).map_or(0.0, |(w, _)| w)
    }

    /// `pane`'s width class.
    pub fn pane_size(&self, cx: &weft::Cx, pane: Pane) -> Size {
        Size::of(self.pane_width(cx, pane))
    }
}
