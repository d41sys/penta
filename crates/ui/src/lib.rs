//! Penta's design system: the tokens, the text roles and the components every pane is built
//! from. A pane picks a component and a role; it never writes a size, a gap, a radius, a
//! weight or a colour of its own (data colours, `theme::method_color` and the like, aside). A
//! pane that needs a new one adds it here.
//!
//! # The system
//!
//! - **Type** ([`text`]): sans for the interface, mono only for data. Weights 400 and 600.
//!   Table heads, chips, tags and tabs are `label`, sentence case, never bold. Figures that
//!   compare are [`text::figure`]: right-aligned mono, tabular.
//! - **Space** ([`space`], [`Tokens`]): words start on `inset` (16) from a region's side and
//!   `block` (12) from its top, in every viewer and editor, so switching views moves nothing;
//!   `gap` (8) between controls.
//! - **Controls** ([`controls`]): one height in a pane body (`control_h`, 32), 28 in the top
//!   bar and an island's header. One [`Kind::Primary`] per page: Add rule, Start attack, Save.
//!   A second choice beside it is secondary and visibly a button.
//! - **Colour** ([`color`]): the accent is for the primary action, the selection and focus, and
//!   nothing else. [`color::rail`] is the list column, [`color::group`] a grouped form.
//! - **Words**: sentence case, "URL" and "ID" in capitals, counts by plural ([`count_label`]),
//!   no "(s)", no middle dots. New words go through the string files.
//!
//! # The page frame
//!
//! **The island header is the only tool row.** A pane returns a [`HeaderTools`] from
//! `panes::header_actions`; the order is fixed: search, count, filter, table settings, icon
//! tools, "More", then the one primary. When the header gets narrow the count goes, search
//! folds into an icon, then tools fold into "More". The body draws no toolbar of its own.
//! Tools that act on one part (Pretty/Raw, Copy) stay in that part's strip.
//!
//! ```ignore
//! ui::header_tools("organizer-toolbar")
//!     .search("organizer-search", "Search items", &o.search, set_search)
//!     .count(ui::count_label(n, "item", "items"))
//!     .filter("organizer-filter", active, |s, on| set_panel(s, Panel::Filter, on), filter)
//!     .table_settings("organizer-columns", |s, on| set_panel(s, Panel::Columns, on), columns)
//!     .tool("organizer-refresh", "Reload", Builtin::Refresh, false, |s, _| reload(s))
//!     .more(MenuOption::new("Manual stash…").on_press(open_manual))
//!     .primary("organizer-stash-latest", "Stash latest exchange", None, false, stash)
//! ```
//!
//! **An empty page** shows no search, count, filter or table head, and no primary in the
//! header: the [`empty_state`] (picture, one title, one sentence) holds the one primary, with a
//! quiet second action beside it if there is one. A search with no match keeps the search and
//! says so ([`empty_scene`] with `Art::NoResults`). A viewer with nothing to draw, too small
//! for a picture, says why with [`empty_words`].
//!
//! # Two columns: a rail and a detail
//!
//! [`master_detail`] is the only list-and-detail layout: the [`color::rail`] column runs from
//! the header to the foot, the detail keeps its own colour, and under
//! the compact width they stack, rail first. Lay each side out from `layout()`:
//!
//! ```ignore
//! let split = ui::master_detail("rules-split", "Resize rules and editor", &s.split, size);
//! let form_w = split.layout().second.0;
//! split.build(cx, rail, detail, |s| &mut s.split)
//! ```
//!
//! The rail is an optional [`rail_head`] (title, trailing icon buttons) over a [`rail_list`] of
//! [`rail_row`]s: a name, then an optional muted detail, a leading icon or switch, a trailing
//! count or tag; `level` and `expanded` for nesting. A real table of many columns stays a
//! [`grid::Table`], full width or beside the rail, never inside it. The detail opens only when
//! something is chosen; until then the table has the room.
//!
//! # Forms and footers
//!
//! Related settings sit in one filled [`form::group`] with a title; its rows are told apart by
//! space, never a line each. Short fields share a row of equal columns: [`form::grid`] with a
//! [`form::Width`] per cell (short, medium, full) keeps each control above its class minimum
//! and all right edges on one line. Help that is not needed to act goes behind [`info`] after
//! the label; what is wrong with a field is [`form::error`] under it. Buttons that end a page
//! or part sit in [`action_bar`] (its own fill; toasts stand above it).
//!
//! ```ignore
//! form::group(cx, "rule", "Edit rule", None, [form::grid(cx, form_w, cells)])
//! ui::action_bar(cx, "rule-bar", [delete], [cancel, save])
//! ```
//!
//! # Messages and states
//!
//! **No banners or callouts.** What happened is a toast (`Tone::Success` for a saved result).
//! What is wrong with a field is red text under it. A part that failed says so in its place
//! with Try again: [`error_state`] for a region, [`error_line`] beside content that stays.
//! [`loading_state`] while it reads.
//!
//! # Other components
//!
//! - **Scrolling** has no bar: use [`FadeScroll`], never `.scroll_y()`; a virtual grid with a
//!   sticky header uses [`fades_over`].
//! - **Text**: [`text_area`] is the one multi-line input, [`code_view`] the one read-only text;
//!   find's matches are [`Marks`].
//! - **Parts** ([`part`]): a titled strip over a body or well, for viewers and editors; told
//!   apart by a line or a gap (Settings › Appearance › Parts). A pane never draws a strip, a
//!   grey fill, a radius or a split line itself.
//! - **Check controls** ([`checkbox`], [`switch`], [`radio_group`]) and groups of options
//!   ([`option_list`]) are the only ones a pane builds.
//! - **Segmented** ([`segmented`]): its track is as wide as its segments. **Popups**
//!   ([`popover_panel`], [`select`], [`dropdown`]) share one radius rule and stay below the top
//!   bar with a height limit.
//! - **Tables** ([`grid::Table`]) over one column model; the first column's words on the inset.
//! - **Splits** ([`split`]) other than [`master_detail`]: a request over a response, a table
//!   over its detail.

pub mod bounded;
pub mod chart;
mod checks;
mod controls;
mod dialog;
pub mod form;
pub mod grid;
mod header;
mod held;
mod illustration;
mod layout;
pub mod listing;
mod options;
pub mod part;
pub mod plugin_view;
mod popover;
mod rail;
mod scroll;
mod split;
mod tabs;
#[cfg(test)]
mod testing;
pub mod text;
pub mod theme;
mod time;
pub mod tokens;
pub mod tool;
mod wells;

pub use checks::{checkbox, radio_group, switch};
pub use controls::{
    ButtonRow, IconBtn, Kind, button, button_row, chip_toggle, chrome_button, controls, field, icon_button,
    input_look, key_hint, pill_close_button, segmented, select, tag, wrap_toggle,
};
pub use dialog::dialog;
pub use header::{HeaderTools, header_tools};
pub use held::{Held, memo_block};
pub use illustration::Art;
pub use layout::{
    Item, MIN_WINDOW, code_editor, control_w, count_label, data_w, dialog_footer, divider,
    empty_scene, empty_state, empty_words, error_line, error_state, fonts, loading_state, region,
    section_header, strip, strip_head, text_w, toolbar, vdivider,
};
pub use options::option_list;
pub use part::{card, heading_bar, part};
pub use popover::{Column, dropdown, popover_panel, table_settings};
pub use rail::{
    MasterDetail, RailRow, action_bar, action_bar_h, info, master_detail, rail_head, rail_list,
    rail_row,
};
pub use scroll::{FadeScroll, Surface, fades_over, probe, probed, track, wheel_for};
pub use split::{Axis, DIVIDER, Split, SplitState, Splits, split};
pub use tabs::{
    SubTab, subtab_bar, subtab_menu, subtab_menu_width, subtab_shows_active, subtabs_width,
    tab_cell, tab_divider, tab_strip, tab_words,
};
pub use time::{clock, clock_or, utc_stamp};
pub use tokens::{Parts, Tokens, color, space};
pub use wells::{
    Marks, bounded_text_area, code_view, line_ranges, marked_spans, marks_version, text_area,
    text_version,
};

/// What the components ask of the state they are drawn over. Everything else a component
/// needs is passed to it, so a pane's state stays the pane's.
pub trait UiState: 'static {
    /// The key of the [`toolbar`] whose "More" menu is open.
    fn open_overflow(&self) -> Option<&str>;

    /// Opens the "More" menu of the toolbar keyed `key`, or shuts the open one.
    fn set_open_overflow(&mut self, key: Option<String>);

    /// Tells the user `words` in passing.
    fn toast(&mut self, tone: weft::kit::Tone, words: String);
}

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
