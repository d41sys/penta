//! The stage under the top bar (React's `.tern-stage` and `SplitTree`): the active tab's split
//! tree drawn as islands with the gutters between them, and the side tab column when tabs go
//! down the side.

use weft::kit::{ContextMenu, Grip, MenuOption};
use weft::{
    Act, Align, ContextEvent, Cursor, Cx, DragEvent, DragPhase, Edges, El, Justify, Role, col, el,
    icon, row,
};

use super::{Axis, Node, Zone, icons, topbar};
use crate::App;
use crate::panes::{self, Block, Pane};
use ui::{self, FadeScroll, Tokens, space, text};

/// The Lines look's gutter: the hairline itself, so two panes share an edge.
const FLUSH_GUTTER: f32 = 1.0;
/// How far the grab area of a flush gutter reaches on each side of its line.
const FLUSH_GRAB: f32 = space::XS;
/// The close button's glyph, smaller than the top bar's icons; its hit area is chrome high.
const CLOSE_GLYPH: f32 = 12.0;
/// The grip's pill (`.tn-grip`) on the middle of the island's top edge, which runs through
/// its upper part; the header keeps what it takes of the island clear.
const GRIP_W: f32 = 32.0;
const GRIP_H: f32 = 10.0;
const GRIP_ABOVE: f32 = 4.0;
/// An island narrower than this leaves its header's icon and section rule out.
const HEADER_TIGHT_W: f32 = 180.0;
/// How much wider a name is set semibold than [`ui::text_w`] measures it.
const BOLD_ROOM: f32 = 1.06;
/// The least width worth giving a pane's cut name.
const NAME_LEAST: f32 = 24.0;
/// What a pane's grip carries: this and the pane's id.
const PANE_PAYLOAD: &str = "pane:";
/// The share of an island's width or height each edge drop target takes.
const EDGE: f32 = 0.25;
/// `.tn-drop`: accent at 16 % with a 1.5 px ring at 70 %; the swap mark is inset 18 %.
const DROP_FILL: f32 = 0.16;
const DROP_RING: f32 = 1.5;
const DROP_RING_ALPHA: f32 = 0.7;
const SWAP_INSET: f32 = 0.18;
/// The island being dragged, faded.
const HELD_OPACITY: f32 = 0.5;

fn side_tabs_visible(app: &App) -> bool {
    app.shell.appearance.tabs == super::appearance::TabsPlace::Side
        && !app.shell.layout_prefs.hide_side_tabs
}

fn side_tabs_w(app: &App) -> f32 {
    let w = app.shell.layout_prefs.side_tab_width.clamp(
        super::layout_state::SIDE_TAB_WIDTH_RANGE.0,
        super::layout_state::SIDE_TAB_WIDTH_RANGE.1,
    );
    f32::from(w)
}

/// The room the islands share: the stage's, less the parked panes' strip and the docks.
fn room(app: &App, cx: &Cx) -> (f32, f32) {
    let (w, h) = stage_room(app, cx);
    let (left, right, bottom) = dock_rooms(app, cx);
    (
        (w - left - right).max(0.0),
        (h - park_strip_h(app, cx) - bottom).max(0.0),
    )
}

/// The width of the divider between a dock and the tabs, which sizes the dock.
const DOCK_DIVIDER: f32 = space::MD;

/// What the left, right and bottom dock take from the stage this frame, each with its
/// divider; 0 for an empty edge.
fn dock_rooms(app: &App, cx: &Cx) -> (f32, f32, f32) {
    let (l, r, b) = app.shell.layout_runtime.docks.sizes(stage_room(app, cx));
    let with = |size: f32| if size > 0.0 { size + DOCK_DIVIDER } else { 0.0 };
    (with(l), with(r), with(b))
}

/// The box of the dock on `edge`, bar and pane together; `None` for an empty edge. A side
/// dock is as tall as the stage, the bottom one as wide as the tabs between the side docks.
fn dock_box(app: &App, cx: &Cx, edge: ::workspace::Edge) -> Option<(f32, f32)> {
    app.shell.layout_runtime.docks.get(edge)?;
    let (left, right, bottom) = dock_rooms(app, cx);
    Some(match edge {
        ::workspace::Edge::Left => ((left - DOCK_DIVIDER).max(0.0), stage_room(app, cx).1),
        ::workspace::Edge::Right => ((right - DOCK_DIVIDER).max(0.0), stage_room(app, cx).1),
        ::workspace::Edge::Bottom => (room(app, cx).0, (bottom - DOCK_DIVIDER).max(0.0)),
    })
}

/// A docked pane's island: its dock's box less the bar over it and the border.
fn dock_island(app: &App, cx: &Cx, edge: ::workspace::Edge) -> Option<(f32, f32)> {
    let (w, h) = dock_box(app, cx, edge)?;
    let border = island_edge(app);
    let bar = Tokens::of(cx.theme()).bar_h + 1.0;
    Some(((w - border).max(0.0), (h - border - bar).max(0.0)))
}

/// The pane docked on `edge`: a bar that names it, sends it back to a tab and closes it, and
/// the pane under it.
fn dock(app: &App, cx: &Cx, edge: ::workspace::Edge) -> Option<El<App>> {
    let pane = app.shell.layout_runtime.docks.get(edge)?.pane;
    let (w, h) = dock_box(app, cx, edge)?;
    let t = cx.theme();
    let tk = Tokens::of(t);
    let flush = app.shell.appearance.flush();
    let id = edge.id();
    let bar = row()
        .key(format!("shell-dock-{id}-bar"))
        .w_full()
        .h(tk.bar_h)
        .shrink(0.0)
        .pad_start(tk.inset)
        .pad_end(space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(icon(pane.icon()).size(tk.icon).color(t.colors.accent).el())
        .child(
            text::body_strong(t, panes::label(cx.strings(), pane))
                .key(format!("shell-dock-{id}-title"))
                .max_lines(1)
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            ui::chrome_button(
                &format!("shell-dock-{id}-undock"),
                cx.text("shell.stage.move_back_to_tab"),
                weft::Builtin::Layout,
            )
            .on_press(move |s: &mut App, a: &mut Act| s.undock_pane(a, edge))
            .build(cx),
        )
        .child(
            ui::chrome_button(
                &format!("shell-dock-{id}-close"),
                cx.text("shell.stage.close"),
                icons::close(),
            )
            .on_press(move |s: &mut App, a: &mut Act| s.close_pane(a, pane))
            .build(cx),
        );
    let mut tile = col()
        .key(format!("shell-dock-{id}"))
        .role(Role::Group)
        .label(cx.format(
            "shell.stage.docked_on",
            &[
                ("panes", &(panes::label(cx.strings(), pane))),
                ("id", &cx.text(super::side_key(id))),
            ],
        ))
        .w(w)
        .h(h)
        .shrink(0.0)
        .fill(ui::color::island(t))
        .clip()
        .child(bar)
        .child(ui::divider(t))
        .child(col().w_full().grow(1.0).h(0.0).min_h(0.0).child(island(
            app,
            cx,
            pane,
            false,
            false,
            dock_island(app, cx, edge)?,
        )));
    if !flush {
        tile = tile
            .border(1.0, ui::color::hairline(t))
            .radius(tk.radius.island);
    }
    Some(tile)
}

/// The divider between the dock on `edge` and the tabs: a drag sizes the dock.
fn dock_divider(app: &App, cx: &Cx, edge: ::workspace::Edge) -> El<App> {
    use ::workspace::Edge;
    let t = cx.theme();
    let side = edge.is_side();
    // The drag starts from the size drawn, which a small window makes less than the size
    // kept, and stops at the share of the stage the docks may take.
    let (stage_w, stage_h) = stage_room(app, cx);
    let (drawn, most) = match dock_box(app, cx, edge) {
        Some((w, _)) if side => (w, stage_w * ::workspace::DOCK_SHARE),
        Some((_, h)) => (h, stage_h * ::workspace::DOCK_SHARE),
        None => (0.0, 0.0),
    };
    let mut divider = el()
        .key(format!("shell-dock-{}-divider", edge.id()))
        .role(Role::Separator)
        .label(cx.format(
            "shell.stage.resize_dock",
            &[("id", &cx.text(super::side_key(edge.id())))],
        ))
        .shrink(0.0)
        .cursor(if side {
            Cursor::ResizeX
        } else {
            Cursor::ResizeY
        })
        .align(Align::Center)
        .justify(Justify::Center)
        .on_drag(move |s: &mut App, e: DragEvent| match e.phase {
            DragPhase::Start => s.shell.dock_drag = drawn,
            DragPhase::Move => {
                let by = match edge {
                    Edge::Left => e.dx,
                    Edge::Right => -e.dx,
                    Edge::Bottom => -e.dy,
                };
                let size = (s.shell.dock_drag + by).min(most);
                s.shell.layout_runtime.docks.resize(edge, size);
            }
            DragPhase::End => s.save_tabs(),
        });
    divider = if side {
        divider.w(DOCK_DIVIDER).h_full()
    } else {
        divider.h(DOCK_DIVIDER).w_full()
    };
    if app.shell.appearance.flush() {
        let rule = if side {
            el().w(1.0).h_full()
        } else {
            el().h(1.0).w_full()
        };
        divider = divider.child(rule.fill(ui::color::hairline(t)));
    }
    divider
}

/// The stage's room, the window less the top bar, the stage's padding, the files panel and
/// the side tab column.
fn stage_room(app: &App, cx: &Cx) -> (f32, f32) {
    let size = cx.size();
    let a = &app.shell.appearance;
    let pad = edge_gap(app);
    let side = files_w(app)
        + if side_tabs_visible(app) {
            side_tabs_w(app) + pad.max(pane_gap(app))
        } else {
            0.0
        };
    let border = if a.flush() { 1.0 } else { 0.0 };
    let footer = super::footer::height(app, cx);
    (
        (size.0 - 2.0 * pad - side).max(0.0),
        (size.1 - Tokens::of(cx.theme()).bar_h - pad - border - footer).max(0.0),
    )
}

/// The room the parked panes' strip takes under the islands; none while nothing is parked.
fn park_strip_h(app: &App, cx: &Cx) -> f32 {
    if app.shell.layout_runtime.parked.is_empty() {
        0.0
    } else {
        Tokens::of(cx.theme()).chrome_h + space::SM
    }
}

/// The parked panes, one button each under the islands: a press deals the pane back in.
fn park_strip(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let mut strip = row()
        .key("shell-park-strip")
        .role(Role::Group)
        .label(cx.text("shell.stage.parked_panes"))
        .w_full()
        .h(park_strip_h(app, cx))
        .shrink(0.0)
        .pad_edges(Edges {
            top: space::SM,
            left: if app.shell.appearance.flush() {
                tk.inset
            } else {
                0.0
            },
            ..Edges::default()
        })
        .gap(tk.gap)
        .align(Align::Center)
        .child(text::caption(t, cx.text("shell.stage.parked")).key("shell-park-strip-label"));
    for &pane in &app.shell.layout_runtime.parked {
        strip = strip.child(
            ui::chrome_button(
                &format!("shell-park-{}", pane.id()),
                &cx.format(
                    "shell.stage.bring_back",
                    &[("panes", &(panes::label(cx.strings(), pane)))],
                ),
                pane.icon(),
            )
            .on_press(move |s: &mut App, a: &mut Act| s.unpark_pane(a, pane))
            .build(cx),
        );
    }
    strip
}

/// The floating pane's box: at most this, and no more than this share of the stage.
const FLOAT_SIZE: (f32, f32) = (480.0, 340.0);
const FLOAT_SHARE: (f32, f32) = (0.5, 0.6);

/// The floating pane's box, bar and island together.
fn float_box(app: &App, cx: &Cx) -> (f32, f32) {
    let (w, h) = room(app, cx);
    (
        FLOAT_SIZE.0.min(w * FLOAT_SHARE.0),
        FLOAT_SIZE.1.min(h * FLOAT_SHARE.1),
    )
}

/// The floating pane's island, the box less its bar and border.
fn float_island(app: &App, cx: &Cx) -> (f32, f32) {
    let (w, h) = float_box(app, cx);
    let tk = Tokens::of(cx.theme());
    ((w - 2.0).max(0.0), (h - 2.0 - tk.bar_h - 1.0).max(0.0))
}

/// The pane that floats over every tab, in its corner of the stage: a bar to move, dock and
/// close it by, and the pane under it.
fn floating(app: &App, cx: &Cx, pane: impl Into<Block>, corner: ::workspace::Corner) -> El<App> {
    let pane = pane.into();
    let t = cx.theme();
    let tk = Tokens::of(t);
    let (w, h) = float_box(app, cx);
    let (left, top) = corner.sides();
    let bar = row()
        .key("shell-float-bar")
        .w_full()
        .h(tk.bar_h)
        .shrink(0.0)
        .pad_start(tk.inset)
        .pad_end(space::XS)
        .gap(tk.gap)
        .align(Align::Center)
        .child(icon(pane.icon()).size(tk.icon).color(t.colors.accent).el())
        .child(
            text::body_strong(t, panes::label(cx.strings(), pane))
                .key("shell-float-title")
                .max_lines(1)
                .grow(1.0)
                .min_w(0.0),
        )
        .child(
            ui::chrome_button(
                "shell-float-move",
                cx.text("shell.stage.move_to_next_corner"),
                weft::Builtin::Move,
            )
            .on_press(|s: &mut App, _: &mut Act| {
                s.shell.move_floating();
            })
            .build(cx),
        )
        .child(
            ui::chrome_button(
                "shell-float-dock",
                cx.text("shell.stage.dock_back_in_tab"),
                weft::Builtin::Layout,
            )
            .on_press(|s: &mut App, a: &mut Act| s.dock_floating_pane(a))
            .build(cx),
        )
        .child(
            ui::chrome_button(
                "shell-float-close",
                cx.text("shell.stage.close"),
                icons::close(),
            )
            .on_press(|s: &mut App, a: &mut Act| s.close_floating_pane(a))
            .build(cx),
        );
    let edge = space::MD;
    let mut tile = col()
        .key("shell-float")
        .role(Role::Group)
        .label(cx.format(
            "shell.stage.floating",
            &[("panes", &(panes::label(cx.strings(), pane)))],
        ))
        .absolute()
        .w(w)
        .h(h)
        .fill(ui::color::island(t))
        .border(1.0, ui::color::hairline(t))
        .radius(tk.radius.island)
        .shadow(t.shadows.high)
        .clip()
        .child(bar)
        .child(ui::divider(t))
        .child(col().w_full().grow(1.0).h(0.0).min_h(0.0).child(island(
            app,
            cx,
            pane,
            false,
            false,
            float_island(app, cx),
        )));
    tile = if left {
        tile.left(edge)
    } else {
        tile.right(edge)
    };
    if top {
        tile.top(edge)
    } else {
        tile.bottom(edge + park_strip_h(app, cx) + dock_rooms(app, cx).2)
    }
}

/// Between two islands (Settings › Appearance › Block gap).
fn pane_gap(app: &App) -> f32 {
    f32::from(app.shell.appearance.pane_gap)
}

/// Between the islands and the window's edges; none in a flush layout.
fn edge_gap(app: &App) -> f32 {
    if app.shell.appearance.flush() {
        0.0
    } else {
        f32::from(app.shell.appearance.edge_gap)
    }
}

fn gutter_of(app: &App) -> f32 {
    if app.shell.appearance.flush() {
        FLUSH_GUTTER
    } else {
        pane_gap(app)
    }
}

/// The width of the divider between the files panel and the stage.
const FILES_DIVIDER_W: f32 = space::MD;

/// The room the files panel takes from the stage's width, its divider included.
fn files_w(app: &App) -> f32 {
    if app.files.panel_open {
        app.files.panel_w + FILES_DIVIDER_W
    } else {
        0.0
    }
}

/// The files panel on the stage's left, with the divider that sizes it.
fn files_panel(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let divider = el()
        .key("shell-files-divider")
        .role(Role::Separator)
        .label(cx.text("shell.stage.resize_files_panel"))
        .w(FILES_DIVIDER_W)
        .h_full()
        .shrink(0.0)
        .cursor(Cursor::ResizeX)
        .align(Align::Center)
        .justify(Justify::Center)
        .on_drag(move |s: &mut App, e: DragEvent| match e.phase {
            DragPhase::Start => s.shell.files_drag_w = s.files.panel_w,
            DragPhase::Move => {
                let w = s.shell.files_drag_w + e.dx;
                panes::files::set_panel_w(s, w);
            }
            DragPhase::End => s.save_files_panel(),
        })
        .child(el().w(1.0).h_full().fill(ui::color::hairline(t)));
    row()
        .key("shell-files")
        .h_full()
        .shrink(0.0)
        .child(
            col()
                .key("shell-files-column")
                .w(app.files.panel_w)
                .h_full()
                .shrink(0.0)
                .child(panes::files::panel(app, cx)),
        )
        .child(divider)
}

/// What an island draws above its body.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Header {
    /// The title bar: what the pane is, its sections and controls, grip and close.
    Full,
    /// Only the sections and the header actions, when the title bar is off but the pane has
    /// either, so they stay reachable.
    Slim,
    None,
}

impl Header {
    fn of(app: &App, cx: &Cx, pane: impl Into<Block>, many: bool) -> Header {
        let pane = pane.into();
        // A floating or docked pane is named by its own bar.
        if !app.shell.aside(pane)
            && app
                .shell
                .appearance
                .pane_headers
                .shown(if many { 2 } else { 1 })
        {
            Header::Full
        } else if !panes::subtabs(app, pane).is_empty()
            || !panes::header_actions(app, cx, pane).is_empty()
        {
            Header::Slim
        } else {
            Header::None
        }
    }

    /// The room it takes above the body, its rule included.
    fn height(self, bar_h: f32) -> f32 {
        if self == Header::None {
            0.0
        } else {
            bar_h + 1.0
        }
    }
}

/// The sizes of a split's two sides out of `size`.
fn sides(axis: Axis, ratio: f32, size: (f32, f32), gutter: f32) -> ((f32, f32), (f32, f32), f32) {
    let main = match axis {
        Axis::Right => size.0,
        Axis::Down => size.1,
    };
    let span = (main - gutter).max(1.0);
    let a = span * ratio;
    let b = span - a;
    match axis {
        Axis::Right => ((a, size.1), (b, size.1), span),
        Axis::Down => ((size.0, a), (size.0, b), span),
    }
}

fn find(
    node: &Node<Block>,
    pane: impl Into<Block>,
    size: (f32, f32),
    gutter: f32,
) -> Option<(f32, f32)> {
    let pane = pane.into();
    match node {
        Node::Leaf(p) => (*p == pane).then_some(size),
        Node::Split(s) => {
            let (a, b, _) = sides(s.axis, s.ratio, size, gutter);
            find(&s.first, pane, a, gutter).or_else(|| find(&s.second, pane, b, gutter))
        }
    }
}

/// The size of `pane`'s body (its island less the edge and the header), when it is in view.
/// Settings folds its navigation into a rail by it, as React's container query does.
pub fn pane_body_size(app: &App, cx: &Cx, pane: impl Into<Block>) -> Option<(f32, f32)> {
    let pane = pane.into();
    let (w, h) = island_size(app, cx, pane)?;
    let edge = island_edge(app);
    let find = super::find::bar_height(app, cx, pane);
    let tab = app.shell.active_tab();
    let zoomed = tab.is_some_and(|t| app.shell.zoomed.is_some_and(|z| t.root.contains(z)));
    let many = !app.shell.aside(pane) && !zoomed && !matches!(tab?.root, Node::Leaf(_));
    let header = Header::of(app, cx, pane, many).height(Tokens::of(cx.theme()).bar_h);
    Some((w - edge, h - edge - header - find))
}

/// The width of `pane`'s body, when it is in view: [`pane_body_size`] without the height,
/// which alone depends on the find bar (and its matching).
pub fn pane_body_width(app: &App, cx: &Cx, pane: impl Into<Block>) -> Option<f32> {
    let pane = pane.into();
    island_size(app, cx, pane).map(|(w, _)| w - island_edge(app))
}

impl App {
    /// The width of `pane`'s body in this frame (0 when it is not shown).
    pub fn pane_width(&self, cx: &Cx, pane: impl Into<Block>) -> f32 {
        let pane = pane.into();
        pane_body_width(self, cx, pane).unwrap_or(0.0)
    }

    /// `pane`'s width class.
    pub fn pane_size(&self, cx: &Cx, pane: impl Into<Block>) -> ui::Size {
        let pane = pane.into();
        ui::Size::of(self.pane_width(cx, pane))
    }

    /// The box of `pane`'s body (width, height), (0, 0) when it is not shown: the span of a
    /// pane whose tools are in its header.
    pub fn body_box(&self, cx: &Cx, pane: impl Into<Block>) -> (f32, f32) {
        pane_body_size(self, cx, pane.into()).unwrap_or((0.0, 0.0))
    }

    /// The height of `pane`'s body under a one-row toolbar (0 when it is not
    /// shown): the span of a split that fills the rest of the pane.
    pub fn below_toolbar(&self, cx: &Cx, pane: impl Into<Block>) -> f32 {
        let pane = pane.into();
        let tk = Tokens::of(cx.theme());
        let body_h = pane_body_size(self, cx, pane).map_or(0.0, |(_, h)| h);
        (body_h - tk.control_h - 2.0 * ui::space::SM).max(0.0)
    }

    /// The box under a one-row toolbar in `pane` (width, height): the span of a split that
    /// fills the rest of the pane.
    pub fn body_span(&self, cx: &Cx, pane: impl Into<Block>) -> (f32, f32) {
        let pane = pane.into();
        (self.pane_width(cx, pane), self.below_toolbar(cx, pane))
    }
}

fn island_size(app: &App, cx: &Cx, pane: impl Into<Block>) -> Option<(f32, f32)> {
    let pane = pane.into();
    if app.shell.floating() == Some(pane) {
        return Some(float_island(app, cx));
    }
    if let Some(edge) = app.shell.layout_runtime.docks.edge_of(pane) {
        return dock_island(app, cx, edge);
    }
    let tab = app.shell.active_tab()?;
    // A zoomed pane has the tab's room to itself; the others are not drawn.
    if let Some(zoomed) = app.shell.zoomed.filter(|z| tab.root.contains(*z)) {
        return (zoomed == pane).then(|| room(app, cx));
    }
    find(&tab.root, pane, room(app, cx), gutter_of(app))
}

/// The island's border, both sides together.
fn island_edge(app: &App) -> f32 {
    if app.shell.appearance.flush() {
        0.0
    } else {
        2.0
    }
}

/// What is being dragged over the islands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Held {
    /// A pane, by its grip.
    Pane(Block),
    /// A tab, by the top bar's strip or the side column.
    Tab(u32),
}

/// What is being dragged over the stage, while something is.
fn held(cx: &Cx) -> Option<Held> {
    let d = cx.drag()?;
    if let Some(pane) = d
        .payload
        .strip_prefix(PANE_PAYLOAD)
        .and_then(|id| Block::parse(id, &Pane::ALL))
    {
        return Some(Held::Pane(pane));
    }
    d.payload
        .strip_prefix(topbar::TAB_PAYLOAD)
        .and_then(|id| id.parse().ok())
        .map(Held::Tab)
}

/// The island header's sub-tabs (`panes::subtabs`), in the kit's sub-tab bar.
fn subtab_strip(app: &App, cx: &Cx, pane: impl Into<Block>) -> Option<El<App>> {
    let pane = pane.into();
    let tabs = panes::subtabs(app, pane);
    if tabs.is_empty() {
        return None;
    }
    Some(ui::subtab_bar(
        cx,
        &format!("shell-island-{}-subtabs", pane.id()),
        &cx.format(
            "shell.stage.sections",
            &[("title", &cx.text(pane.title_key()))],
        ),
        tabs,
        move |s, a, i| panes::select_subtab(s, a, pane, i),
    ))
}

/// The six-dot handle a pane is dragged by: a tab on the middle of the island's top edge
/// (`.tn-grip`). It is drawn over the header, so it is only there while the pointer is on
/// the island or the pane is held.
fn grip(cx: &Cx, pane: impl Into<Block>, island_w: f32) -> El<App> {
    let pane = pane.into();
    let t = cx.theme();
    row()
        .key(format!("shell-island-{}-grip", pane.id()))
        .role(Role::Button)
        .label(cx.format("shell.stage.move", &[("title", &cx.text(pane.title_key()))]))
        .tooltip(cx.text("shell.stage.drag_to_move"))
        .absolute()
        .top(-GRIP_ABOVE)
        .left(((island_w - GRIP_W) / 2.0).max(0.0))
        .w(GRIP_W)
        .h(GRIP_H)
        .radius(Tokens::of(t).radius.control)
        .fill(ui::color::surface(t))
        .hover_fill(ui::color::hover(t))
        .align(Align::Center)
        .justify(Justify::Center)
        .cursor(Cursor::Grab)
        .child(Grip::horizontal().build(cx))
        .draggable(format!("{PANE_PAYLOAD}{}", pane.id()))
}

/// Where a held pane lands on `target`: one drop target per zone, and the place it would take
/// lit under the one the pointer is over. A held tab docks on an edge only (it has no pane to
/// swap with).
fn drop_layer(cx: &Cx, target: impl Into<Block>, size: (f32, f32), held: Held) -> El<App> {
    let target = target.into();
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = target.id();
    let (w, h) = size;
    let over = cx
        .drag()
        .and_then(|d| d.over)
        .and_then(|o| o.key)
        .and_then(|k| {
            Zone::ALL
                .into_iter()
                .find(|z| k.as_str() == format!("shell-island-{id}-drop-{}", z.id()))
        });
    let mut layer = el()
        .key(format!("shell-island-{id}-drop"))
        .absolute()
        .left(0.0)
        .top(0.0)
        .w(w)
        .h(h);
    if let Some(zone) = over {
        // `.tn-drop`: the half it splits, or the middle it swaps into.
        let inset = space::XS + space::XXS;
        let (x, y, lw, lh, r) = match zone {
            Zone::Left => (
                inset,
                inset,
                w / 2.0 - inset,
                h - 2.0 * inset,
                tk.radius.island,
            ),
            Zone::Right => (
                w / 2.0,
                inset,
                w / 2.0 - inset,
                h - 2.0 * inset,
                tk.radius.island,
            ),
            Zone::Top => (
                inset,
                inset,
                w - 2.0 * inset,
                h / 2.0 - inset,
                tk.radius.island,
            ),
            Zone::Bottom => (
                inset,
                h / 2.0,
                w - 2.0 * inset,
                h / 2.0 - inset,
                tk.radius.island,
            ),
            Zone::Centre => (
                w * SWAP_INSET,
                h * SWAP_INSET,
                w * (1.0 - 2.0 * SWAP_INSET),
                h * (1.0 - 2.0 * SWAP_INSET),
                tk.radius.island,
            ),
        };
        layer = layer.child(
            el().key(format!("shell-island-{id}-drop-mark"))
                .absolute()
                .left(x)
                .top(y)
                .w(lw.max(0.0))
                .h(lh.max(0.0))
                .radius(r)
                .fill(t.colors.accent.with_alpha(DROP_FILL))
                .border(DROP_RING, t.colors.accent.with_alpha(DROP_RING_ALPHA)),
        );
    }
    let zones = Zone::ALL
        .into_iter()
        .filter(|z| matches!(held, Held::Pane(_)) || *z != Zone::Centre);
    for zone in zones {
        let (x, y, zw, zh) = match zone {
            Zone::Left => (0.0, 0.0, w * EDGE, h),
            Zone::Right => (w * (1.0 - EDGE), 0.0, w * EDGE, h),
            Zone::Top => (w * EDGE, 0.0, w * (1.0 - 2.0 * EDGE), h * EDGE),
            Zone::Bottom => (w * EDGE, h * (1.0 - EDGE), w * (1.0 - 2.0 * EDGE), h * EDGE),
            Zone::Centre => (
                w * EDGE,
                h * EDGE,
                w * (1.0 - 2.0 * EDGE),
                h * (1.0 - 2.0 * EDGE),
            ),
        };
        layer = layer.child(
            el().key(format!("shell-island-{id}-drop-{}", zone.id()))
                .absolute()
                .left(x)
                .top(y)
                .w(zw)
                .h(zh)
                .on_item_drop_with(move |s: &mut App, a: &mut Act, drop| {
                    if let Some(moved) = drop
                        .payload
                        .strip_prefix(PANE_PAYLOAD)
                        .and_then(|id| Block::parse(id, &Pane::ALL))
                    {
                        if s.shell.move_pane(moved, target, zone) {
                            s.save_tabs();
                        }
                    } else if let Some(moved) = drop
                        .payload
                        .strip_prefix(topbar::TAB_PAYLOAD)
                        .and_then(|id| id.parse().ok())
                        && s.shell.merge_tab(moved, target, zone)
                    {
                        s.opened_active(a);
                    }
                }),
        );
    }
    layer
}

fn island(
    app: &App,
    cx: &Cx,
    pane: impl Into<Block>,
    focused: bool,
    many: bool,
    size: (f32, f32),
) -> El<App> {
    let pane = pane.into();
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = pane.id();
    let flush = app.shell.appearance.flush();
    let radius = if flush { 0.0 } else { tk.radius.island };
    let (head_icon, head_title) = match pane.group() {
        Some(g) => (g.icon(), cx.text(g.title_key())),
        None => (pane.icon(), cx.text(pane.title_key())),
    };
    let header = Header::of(app, cx, pane, many);
    // One row: what it is and its sections on the pane inset, then its controls, the close
    // button's glyph one inset from the island's edge.
    let mut bar = row()
        .key(format!("shell-island-{id}-bar"))
        .w_full()
        .h(tk.bar_h)
        .shrink(0.0)
        .pad_start(tk.inset)
        .pad_end(tk.inset - (tk.chrome_h - CLOSE_GLYPH) / 2.0)
        .gap(tk.gap)
        .align(Align::Center);
    let closes = many && header == Header::Full;
    let actions = panes::header_actions(app, cx, pane);
    // A narrow island cuts its name first (it keeps it whole in a tooltip), then leaves out its
    // icon, the rule before its sections and, with sections, its name; then its header actions.
    // The sections scroll, and the close button stays.
    let kept = |icon: bool| {
        2.0 * tk.inset
            + if icon { tk.icon + tk.gap } else { 0.0 }
            + if closes { tk.chrome_h + tk.gap } else { 0.0 }
    };
    let tight = header == Header::Full && size.0 < HEADER_TIGHT_W;
    // The tools are never left out: folded, they take their place before the icon does.
    let least = actions.min_width(t);
    let shown_icon = header == Header::Full && !tight && kept(true) + least <= size.0;
    // What the tools have: the island less the icon, the name, the sections and the close.
    let tabs = panes::subtabs(app, pane);
    let title_w = if header == Header::Full && !(tight && !tabs.is_empty()) {
        ui::text_w(tk.text.body.size * BOLD_ROOM, head_title) + tk.gap
    } else {
        0.0
    };
    let tabs_w = if tabs.is_empty() {
        0.0
    } else {
        ui::subtabs_width(t, &tabs) + 2.0 * tk.gap + 1.0
    };
    // A sliver (a third of a narrow window) keeps More and the close button, not its name.
    let named = size.0 >= kept(false) + least + NAME_LEAST;
    // What neither the close button nor the gaps beside the sections and the spacer take.
    let spare = size.0 - kept(false) - 2.0 * tk.gap;
    let floor = least.min(spare);
    let mut room = (size.0 - kept(shown_icon) - title_w - tabs_w - tk.gap).max(
        actions
            .snug_width(t)
            .min(spare - NAME_LEAST - tk.gap)
            .max(floor),
    );
    // What the sections are left with, and whether the active one shows there unscrolled; if
    // not they become one menu, and the title and it come before the tools' own buttons.
    let rule_w = if header == Header::Full && !tight {
        1.0 + tk.gap
    } else {
        0.0
    };
    let beside = |icon: bool| size.0 - kept(icon) - title_w - rule_w - 2.0 * tk.gap;
    let folded = !tabs.is_empty()
        && !ui::subtab_shows_active(t, &tabs, beside(shown_icon) - actions.taken(t, room));
    let mut shown_icon = shown_icon;
    // Folded, the menu keeps its words as long as it can, with the title beside it if both
    // fit; in less it is a chevron, and in a sliver it goes.
    let (mut titled, mut words, mut menu_w) = (true, true, 0.0);
    if folded {
        menu_w = ui::subtab_menu_width(t, &tabs);
        shown_icon = shown_icon && beside(true) - menu_w >= floor;
        titled = named && beside(shown_icon) + tk.gap - menu_w >= floor;
        words = titled || spare - menu_w >= floor;
        if !words {
            menu_w = tk.chrome_h;
        }
        let left = if titled {
            beside(shown_icon)
        } else {
            spare - tk.gap
        };
        room = (left - menu_w).max(floor.min(spare - menu_w));
    }
    let strip = if !folded {
        subtab_strip(app, cx, pane)
    } else if spare >= tk.chrome_h {
        Some(ui::subtab_menu(
            app,
            cx,
            &format!("shell-island-{id}-subtabs"),
            &cx.format(
                "shell.stage.sections",
                &[("title", &cx.text(pane.title_key()))],
            ),
            tabs,
            words,
            move |s: &mut App, a, i| panes::select_subtab(s, a, pane, i),
        ))
    } else {
        None
    };
    if header == Header::Full {
        if shown_icon {
            bar = bar.child(
                icon(head_icon)
                    .size(tk.icon)
                    .color(t.colors.accent)
                    .el()
                    .shrink(0.0),
            );
        }
        // Tight, an island with sections names itself by the section it shows.
        if named && titled && !(tight && strip.is_some()) {
            bar = bar.child(
                text::body_strong(t, head_title)
                    .key(format!("shell-island-{id}-name"))
                    .max_lines(1)
                    .tooltip(head_title)
                    .min_w(0.0)
                    // Beside sections the title stays whole: they are what gives way.
                    .shrink(if strip.is_some() { 0.0 } else { 1.0 }),
            );
        }
    }
    if let Some(strip) = strip {
        if header == Header::Full && !tight && titled {
            bar = bar.child(
                el().w(1.0)
                    .h(space::LG)
                    .shrink(0.0)
                    .fill(ui::color::hairline(t)),
            );
        }
        // The sections scroll sideways when the island is narrow.
        bar = bar.child(if folded {
            strip.shrink(0.0)
        } else {
            strip.shrink(1.0).min_w(0.0)
        });
    }
    bar = bar.child(el().grow(1.0).min_w(0.0));
    // Under this a pane holds its close button and nothing beside it (only the Files panel
    // dragged wide over a narrow window makes one).
    if spare - menu_w >= tk.chrome_h + tk.gap {
        bar = bar.children(actions.build(app, cx, room.max(1.0)));
    }
    if closes {
        bar = bar.child(
            ui::pill_close_button(
                cx,
                &format!("shell-island-{id}-close"),
                &cx.format("shell.stage.close_2", &[("head_title", &head_title)]),
                tk.chrome_h,
                icons::close(),
            )
            .tooltip(cx.format("shell.stage.close_2", &[("head_title", &head_title)]))
            .on_press_with(move |s: &mut App, a| s.close_pane(a, pane)),
        );
    }
    let bar = if many {
        // What the grip takes of the island's top stays clear of the header's controls.
        let clear = GRIP_H - GRIP_ABOVE;
        el().w_full()
            .h(tk.bar_h)
            .shrink(0.0)
            .pad_edges(weft::Edges {
                top: clear,
                right: 0.0,
                bottom: 0.0,
                left: 0.0,
            })
            .child(bar.h(tk.bar_h - clear))
    } else {
        bar
    };
    let mut body = col()
        .key(format!("shell-island-{id}-body"))
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0);
    let pad_h = f32::from(app.shell.layout_prefs.pane_padding_h);
    let pad_v = f32::from(app.shell.layout_prefs.pane_padding_v);
    if pad_h > 0.0 || pad_v > 0.0 {
        body = body.pad_xy(pad_h, pad_v);
    }
    if let Some(find) = super::find::bar(app, cx, pane) {
        body = body.child(find);
    }
    body = body.child(panes::view(pane, app, cx));
    let mut tile = col()
        .key(format!("shell-island-{id}"))
        .role(Role::Group)
        .label(head_title)
        .w_full()
        .h_full()
        .fill(ui::color::island(t))
        .radius(radius)
        .clip()
        .children((header != Header::None).then_some(bar))
        .children((header != Header::None).then(|| ui::divider(t)))
        .child(body)
        // A press anywhere in the island focuses its pane. It listens to the drag every press
        // starts, not to the press: a press handler would take the press from text selection
        // in every pane.
        .on_drag(move |s: &mut App, e: weft::DragEvent| {
            if e.phase == weft::DragPhase::Start {
                s.focus_pane(pane);
            }
        })
        .on_focus_change(move |s: &mut App, inside| {
            if inside {
                s.focus_pane(pane);
            }
        })
        // A secondary press anywhere a pane's own content has no menu for: what the pane
        // itself can do (split, float, zoom, dock, park, close).
        .on_context_menu(move |s: &mut App, ev: ContextEvent| {
            s.focus_pane(pane);
            s.shell.chrome.menu_pane = Some(pane);
            s.shell.chrome.pane_menu.open_at(ev.at);
        });
    // In Lines the panes share their edges and have no box, so the focused pane of a split
    // gets its border as a layer over the whole island: it takes no room, and moving the focus
    // moves nothing.
    if flush && many && focused {
        // Four lines, not one box over the island: a box would be what the pointer is on, and
        // take the presses meant for what is under it.
        let line = || el::<App>().absolute().fill(ui::color::island_focus(t));
        tile = tile.children([
            line()
                .key(format!("shell-island-{id}-focus"))
                .left(0.0)
                .right(0.0)
                .top(0.0)
                .h(1.0),
            line().left(0.0).right(0.0).bottom(0.0).h(1.0),
            line().top(0.0).bottom(0.0).left(0.0).w(1.0),
            line().top(0.0).bottom(0.0).right(0.0).w(1.0),
        ]);
    }
    match held(cx) {
        // Nothing is dropped onto a floating or docked pane: it is in no tab.
        _ if app.shell.aside(pane) => {}
        Some(Held::Pane(held)) if held == pane => tile = tile.opacity(HELD_OPACITY),
        Some(held @ Held::Pane(_)) => tile = tile.child(drop_layer(cx, pane, size, held)),
        // A tab held over its own islands has nothing to dock to.
        Some(held @ Held::Tab(id)) if app.shell.active_tab().is_some_and(|t| t.id != id) => {
            tile = tile.child(drop_layer(cx, pane, size, held));
        }
        _ => {}
    }
    let pane_opacity = f32::from(app.shell.rendering_prefs.pane_opacity_pct) / 100.0;
    let frost_px = f32::from(app.shell.rendering_prefs.glass_frost_pct) * 0.24;
    if frost_px > 0.0 {
        tile = tile.backdrop_blur(frost_px);
    }
    if app.shell.appearance.dim_unfocused && many && !focused {
        let dimmed = app.shell.layout_prefs.unfocused_opacity() * pane_opacity;
        tile = tile.opacity(dimmed);
    } else if pane_opacity < 0.999 {
        tile = tile.opacity(pane_opacity);
    }
    // `.tern-tile.focused`: the focus edge, on the focused island when a tab has several. A
    // tab with one pane has no edge, and the others have none either.
    let edged = many && focused;
    if !flush {
        // The edge's width stays on every island, so the panes' room does not change when the
        // focus moves; only the focused one's is drawn, the others take the island's colour.
        let edge = if edged {
            ui::color::island_focus(t)
        } else {
            ui::color::island(t)
        };
        tile = tile.border(1.0, edge);
    }
    let tile = tile.selected(edged);
    let tile = if app.shell.chrome.menu_pane == Some(pane) {
        ContextMenu::new("shell-pane-menu", tile)
            .items(pane_menu(app, cx, pane))
            .bind(&app.shell.chrome.pane_menu, |s: &mut App| {
                &mut s.shell.chrome.pane_menu
            })
            .build(cx)
    } else {
        tile
    };
    if !many {
        return tile;
    }
    let shown = app.shell.chrome.grip_pane == Some(pane)
        || matches!(held(cx), Some(Held::Pane(h)) if h == pane);
    // The grip is outside the island's clip, so the edge can run through it.
    el().w_full()
        .h_full()
        .on_hover(move |s: &mut App, on| {
            let chrome = &mut s.shell.chrome;
            if on {
                chrome.grip_pane = Some(pane);
            } else if chrome.grip_pane == Some(pane) {
                chrome.grip_pane = None;
            }
        })
        .child(tile)
        .children(shown.then(|| grip(cx, pane, size.0)))
}

/// What a pane's context menu offers: where the pane goes (beside a new terminal, over the
/// tabs, to an edge of the window, to the parked strip) and closing it.
fn pane_menu(app: &App, cx: &Cx, pane: Block) -> Vec<MenuOption<App>> {
    use ::workspace::Edge;
    let shell = &app.shell;
    let aside = shell.aside(pane);
    let in_tab = shell.tab_of(pane).is_some();
    let splits = shell
        .active_tab()
        .is_some_and(|t| t.root.contains(pane) && !matches!(t.root, Node::Leaf(_)));
    let zoomed = shell.zoomed == Some(pane);
    let split = |axis: Axis| {
        move |s: &mut App, a: &mut Act| {
            s.focus_pane(pane);
            s.split_another(a, axis, Pane::Terminal);
        }
    };
    let docks = Edge::ALL
        .into_iter()
        .map(|edge| {
            let words = match edge {
                Edge::Left => cx.text("shell.stage.left"),
                Edge::Right => cx.text("shell.stage.right"),
                Edge::Bottom => cx.text("shell.stage.bottom"),
            };
            MenuOption::new(words)
                .checked(shell.layout_runtime.docks.edge_of(pane) == Some(edge))
                .on_press(move |s: &mut App, a| {
                    if s.shell.dock_pane(pane, edge) {
                        s.opened_active(a);
                    }
                })
        })
        .collect();
    let mut items = vec![
        MenuOption::new(cx.text("shell.stage.terminal_to_right"))
            .icon(icons::columns_2())
            .disabled(!in_tab)
            .on_press(split(Axis::Right)),
        MenuOption::new(cx.text("shell.stage.terminal_below"))
            .icon(icons::rows_2())
            .disabled(!in_tab)
            .on_press(split(Axis::Down)),
        MenuOption::separator(),
    ];
    if aside {
        items.push(
            MenuOption::new(cx.text("shell.stage.move_back_to_tab"))
                .icon(weft::Builtin::Layout)
                .on_press(move |s: &mut App, a| {
                    s.shell.reveal_in_tab(pane);
                    s.opened_active(a);
                }),
        );
    } else {
        items.push(
            MenuOption::new(cx.text("shell.stage.float_over_every_tab"))
                .icon(weft::Builtin::Layers)
                .shortcut(cx, "shell-float-pane")
                .on_press(move |s: &mut App, a| {
                    if s.shell.float_pane(pane) {
                        s.opened_active(a);
                    }
                }),
        );
        items.push(
            MenuOption::new(if zoomed {
                cx.text("shell.stage.unzoom")
            } else {
                cx.text("shell.stage.zoom")
            })
            .icon(weft::Builtin::Expand)
            .shortcut(cx, "shell-zoom-pane")
            .disabled(!splits)
            .on_press(move |s: &mut App, _| {
                s.focus_pane(pane);
                s.toggle_zoom_pane();
            }),
        );
    }
    items.push(
        MenuOption::new(cx.text("shell.stage.dock"))
            .icon(weft::Builtin::Layout)
            .submenu(docks),
    );
    if !aside {
        items.push(
            MenuOption::new(cx.text("shell.stage.park"))
                .icon(weft::Builtin::Layers)
                .shortcut(cx, "shell-park-pane")
                .on_press(move |s: &mut App, a| {
                    if s.shell.park_pane(pane) {
                        s.opened_active(a);
                    }
                }),
        );
    }
    items.extend([
        MenuOption::separator(),
        MenuOption::new(cx.text("shell.stage.close"))
            .icon(icons::close())
            .shortcut(cx, "shell-close-pane")
            .on_press(move |s: &mut App, a| s.close_pane(a, pane)),
    ]);
    items
}

fn gutter(app: &App, cx: &Cx, id: u32, axis: Axis, span: f32) -> El<App> {
    let t = cx.theme();
    let size = gutter_of(app);
    let flush = app.shell.appearance.flush();
    let mut pill = el().fill(t.colors.accent);
    pill = match axis {
        Axis::Right => pill.w(space::XXS).h(space::XXL),
        Axis::Down => pill.w(space::XXL).h(space::XXS),
    };
    if !app.shell.dragging(id) {
        pill = pill.show_on_hover();
    }
    let drag = move |s: &mut App, e: weft::DragEvent| match e.phase {
        DragPhase::Start => s.shell.start_drag(id),
        DragPhase::Move => s.shell.drag_to(
            match axis {
                Axis::Right => e.dx,
                Axis::Down => e.dy,
            } / span,
        ),
        DragPhase::End => s.shell.drag = None,
    };
    let g = match axis {
        Axis::Right => row().w(size).h_full(),
        Axis::Down => col().h(size).w_full(),
    }
    .key(format!("shell-gutter-{id}"))
    .role(Role::Separator)
    .label(cx.format(
        "shell.stage.resize_split",
        &[("label", &cx.text(super::side_key(axis.label())))],
    ))
    .shrink(0.0);
    if !flush {
        return g
            .cursor(match axis {
                Axis::Right => Cursor::ResizeX,
                Axis::Down => Cursor::ResizeY,
            })
            .align(Align::Center)
            .justify(Justify::Center)
            .child(pill)
            .on_drag(drag);
    }
    // The line is the gutter; the grab area is wider than it, over the panes' edges.
    let line = el().fill(ui::color::hairline(t)).absolute();
    let grab = el()
        .absolute()
        .on_drag(drag)
        .align(Align::Center)
        .justify(Justify::Center);
    match axis {
        Axis::Right => g.child(line.w(1.0).h_full().left(0.0).top(0.0)).child(
            grab.w(size + 2.0 * FLUSH_GRAB)
                .h_full()
                .left(-FLUSH_GRAB)
                .top(0.0)
                .cursor(Cursor::ResizeX)
                .child(pill),
        ),
        Axis::Down => g.child(line.h(1.0).w_full().left(0.0).top(0.0)).child(
            grab.h(size + 2.0 * FLUSH_GRAB)
                .w_full()
                .top(-FLUSH_GRAB)
                .left(0.0)
                .cursor(Cursor::ResizeY)
                .child(pill),
        ),
    }
}

fn node(
    app: &App,
    cx: &Cx,
    n: &Node<Block>,
    size: (f32, f32),
    focus: impl Into<Block>,
    alone: bool,
) -> El<App> {
    let focus = focus.into();
    match n {
        Node::Leaf(p) => island(app, cx, *p, *p == focus, !alone, size),
        Node::Split(s) => {
            let (a, b, span) = sides(s.axis, s.ratio, size, gutter_of(app));
            let first = node(app, cx, &s.first, a, focus, false);
            let second = node(app, cx, &s.second, b, focus, false);
            let (box_a, box_b) = match s.axis {
                Axis::Right => (
                    col().grow(s.ratio).w(0.0).min_w(0.0).h_full(),
                    col().grow(1.0 - s.ratio).w(0.0).min_w(0.0).h_full(),
                ),
                Axis::Down => (
                    col().grow(s.ratio).h(0.0).min_h(0.0).w_full(),
                    col().grow(1.0 - s.ratio).h(0.0).min_h(0.0).w_full(),
                ),
            };
            match s.axis {
                Axis::Right => row(),
                Axis::Down => col(),
            }
            .key(format!("shell-split-{}", s.id))
            .w_full()
            .h_full()
            .child(box_a.child(first))
            .child(gutter(app, cx, s.id, s.axis, span))
            .child(box_b.child(second))
        }
    }
}

fn side_tabs(app: &App, cx: &Cx) -> El<App> {
    let mut list = topbar::takes_gap_drops(col())
        .role(Role::TabList)
        .label(cx.text("shell.stage.workspace_tabs"))
        .w(side_tabs_w(app))
        .shrink(0.0)
        .h_full()
        .gap(space::XXS)
        .fade_scroll_y(cx, "shell-side-tabs", ui::Surface::Page);
    if app.shell.layout_prefs.scroll_over_side_tabs {
        list = list.on_wheel_with(|s: &mut App, a: &mut Act, w: weft::WheelEvent| {
            let count = s.shell.tabs.len();
            if count > 1 && w.dy.abs() >= 1.0 {
                let next = if w.dy > 0.0 {
                    (s.shell.active + 1) % count
                } else {
                    (s.shell.active + count - 1) % count
                };
                s.select_tab(a, next);
            }
        });
    }
    for item in topbar::tab_items(app, cx, true) {
        list = list.child(item);
    }
    list.child(
        topbar::end_zone(app, cx, "shell-side-tabs-end", true)
            .w_full()
            .grow(1.0)
            .min_h(space::XL),
    )
}

/// The stage: the active tab's islands, or what stands in for them.
pub fn stage(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let a = &app.shell.appearance;
    let pad = edge_gap(app);
    let body = if let Some(error) = &app.open_error {
        ui::empty_state(
            cx,
            "shell-open-error",
            cx.text("shell.stage.workspace_did_not_open"),
            Some(error),
            Some(
                ui::button(
                    cx,
                    "shell-open-error-switch",
                    cx.text("shell.stage.switch_or_create_workspace"),
                    ui::Kind::Primary,
                )
                .on_press(|s: &mut App, _| s.open_workspace_gate())
                .build(cx),
            ),
        )
    } else if let Some(tab) = app.shell.active_tab() {
        let zoomed_pane = app.shell.zoomed.filter(|z| tab.root.contains(*z));
        let alone = zoomed_pane.is_some() || matches!(tab.root, Node::Leaf(_));
        let content = match zoomed_pane {
            Some(z) => island(app, cx, z, true, false, room(app, cx)),
            None => node(app, cx, &tab.root, room(app, cx), tab.focus, alone),
        };
        col()
            .key("shell-tab-panel")
            .role(Role::TabPanel)
            .label(tab.title_in(app))
            .w_full()
            .h_full()
            .child(content)
    } else {
        ui::empty_state(
            cx,
            "shell-no-tabs",
            cx.text("shell.stage.no_pane_open"),
            Some(cx.text("shell.stage.open_one_with_or_k")),
            None,
        )
    };
    let mut stage = row()
        .key("shell-stage")
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0)
        .pad_edges(Edges {
            top: if a.flush() { 1.0 } else { 0.0 },
            right: pad,
            bottom: pad,
            left: pad,
        });
    if a.flush() {
        stage = stage.child(
            el().absolute()
                .left(0.0)
                .top(0.0)
                .w_full()
                .h(1.0)
                .fill(ui::color::hairline(t)),
        );
    }
    if app.files.panel_open {
        stage = stage.child(files_panel(app, cx));
    }
    if side_tabs_visible(app) {
        stage = stage
            .child(side_tabs(app, cx))
            .child(el().w(pad.max(pane_gap(app))).shrink(0.0));
    }
    let main = col().grow(1.0).w(0.0).min_w(0.0).h_full();
    let parked = !app.shell.layout_runtime.parked.is_empty();
    let floats = app
        .shell
        .layout_runtime
        .floating
        .filter(|_| app.open_error.is_none());
    use ::workspace::Edge;
    let docked = |edge| dock(app, cx, edge).filter(|_| app.open_error.is_none());
    let (left, right, bottom) = (
        docked(Edge::Left),
        docked(Edge::Right),
        docked(Edge::Bottom),
    );
    if !parked && floats.is_none() && left.is_none() && right.is_none() && bottom.is_none() {
        return stage.child(main.child(body));
    }
    // The islands keep the room over the strip and the bottom dock; the floating pane lies
    // over them, and the side docks stand beside it all.
    let mut main = main.child(col().w_full().grow(1.0).h(0.0).min_h(0.0).child(body));
    if parked {
        main = main.child(park_strip(app, cx));
    }
    if let Some(bottom) = bottom {
        main = main
            .child(dock_divider(app, cx, Edge::Bottom))
            .child(bottom);
    }
    if let Some((pane, corner)) = floats {
        main = main.child(floating(app, cx, pane, corner));
    }
    if let Some(left) = left {
        stage = stage.child(left).child(dock_divider(app, cx, Edge::Left));
    }
    stage = stage.child(main);
    if let Some(right) = right {
        stage = stage.child(dock_divider(app, cx, Edge::Right)).child(right);
    }
    stage
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weft::Runtime;

    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;
    use crate::panes::Pane;

    /// A window with a split of History and Repeater in the look `parts`.
    fn split_window(parts: ui::tokens::Parts) -> (tempfile::TempDir, Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        rt.update(|app, act| {
            let mut next = app.shell.appearance;
            next.look.parts = parts;
            app.set_appearance(act, next);
            app.split(act, crate::shell::Axis::Right, crate::panes::Pane::Repeater);
        });
        for _ in 0..10 {
            rt.advance(0.1);
        }
        (temp, rt)
    }

    /// In Lines a split's panes share an edge, held apart by a hairline and no more, reach the
    /// window's edges, and the focused one has a rule instead of a box; Surfaces keeps the
    /// island gap, and a pane alone has no rule.
    #[test]
    fn lines_panes_are_flush_and_surfaces_panes_are_islands() {
        use ui::tokens::Parts;
        let (_t, mut rt) = split_window(Parts::Lines);
        let a = rt.rect_of("shell-island-history").unwrap();
        let b = rt.rect_of("shell-island-repeater").unwrap();
        let (left, right) = if a.x < b.x { (a, b) } else { (b, a) };
        assert!(
            right.x - (left.x + left.w) <= 1.0,
            "a hairline between: {left:?} {right:?}"
        );
        assert!(
            left.x <= 0.5 && (right.x + right.w - 1280.0).abs() <= 0.5,
            "to the window's edges"
        );
        let marks = ["history", "repeater"]
            .iter()
            .filter(|p| rt.rect_of(&format!("shell-island-{p}-focus")).is_some())
            .count();
        assert_eq!(marks, 1, "only the focused pane of a split");

        let (_t, mut rt) = split_window(Parts::Surfaces);
        let a = rt.rect_of("shell-island-history").unwrap();
        let b = rt.rect_of("shell-island-repeater").unwrap();
        let (left, right) = if a.x < b.x { (a, b) } else { (b, a) };
        let gap = f32::from(crate::shell::appearance::Appearance::default().pane_gap);
        assert!(
            (right.x - (left.x + left.w) - gap).abs() <= 0.5,
            "the island gap"
        );
        assert!(rt.rect_of("shell-island-repeater-focus").is_none());
        assert!(rt.rect_of("shell-island-history-focus").is_none());

        let (_t, mut rt) = split_window(Parts::Lines);
        rt.update(|app, act| app.close_pane(act, crate::panes::Pane::Repeater));
        for _ in 0..5 {
            rt.advance(0.1);
        }
        assert!(
            rt.rect_of("shell-island-history-focus").is_none(),
            "alone: no rule"
        );
    }

    /// A split of two panes in a window `w` wide, in Lines.
    fn narrow_window(w: f32) -> (tempfile::TempDir, Runtime<App>) {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(App::new(&dir, true), crate::view, (w, 800.0), 1.0, false);
        crate::setup(&mut rt, true);
        rt.update(|app, act| {
            app.split(act, crate::shell::Axis::Right, crate::panes::Pane::Repeater);
        });
        for _ in 0..10 {
            rt.advance(0.1);
        }
        (temp, rt)
    }

    /// A pane 300 px wide keeps its name, cut, and its handle and close button, all inside it;
    /// the handle shows while the pointer is on the island only.
    #[test]
    fn a_narrow_pane_keeps_a_cut_name_and_its_handle() {
        let (_t, mut rt) = narrow_window(600.0);
        for pane in ["history", "repeater"] {
            let island = rt.rect_of(&format!("shell-island-{pane}")).unwrap();
            assert!(rt.rect_of(&format!("shell-island-{pane}-grip")).is_none());
            rt.pointer_move(island.x + island.w / 2.0, island.y + island.h / 2.0);
            rt.advance(0.1);
            assert!(island.w <= 300.0, "{island:?}");
            let name = rt.rect_of(&format!("shell-island-{pane}-name")).unwrap();
            assert!(name.w > 0.0, "{pane}: a name remains");
            for part in ["grip", "close"] {
                let r = rt.rect_of(&format!("shell-island-{pane}-{part}")).unwrap();
                assert!(
                    r.x >= island.x && r.x + r.w <= island.x + island.w + 0.5,
                    "{pane} {part} {r:?} inside {island:?}"
                );
            }
        }
    }

    /// At any width the pane's title stops short of its sections, and the section shown is on
    /// screen: as a tab, or as the name of the sections' menu.
    #[test]
    fn a_title_never_runs_into_the_sections_and_the_shown_one_is_on_screen() {
        for w in [600.0, 700.0, 900.0, 1100.0, 1600.0] {
            let (_t, mut rt) = narrow_window(w);
            let island = rt.rect_of("shell-island-history").unwrap();
            let strip = rt.rect_of("shell-island-history-subtabs").unwrap();
            if let Some(name) = rt.rect_of("shell-island-history-name") {
                assert!(name.x + name.w < strip.x, "{w}: {name:?} into {strip:?}");
            }
            let shown = crate::panes::subtabs(rt.state(), Pane::History)
                .into_iter()
                .find(|tab| tab.active)
                .unwrap();
            // A menu has no tab of its own: its button is named for the section.
            let tab = rt.rect_of(&shown.key).unwrap_or(strip);
            assert!(
                tab.x >= strip.x && tab.x + tab.w <= strip.x + strip.w + 0.5,
                "{w}: {tab:?} out of view in {strip:?}"
            );
            assert!(
                strip.x + strip.w <= island.x + island.w + 0.5,
                "{w}: {strip:?}"
            );
        }
    }

    /// A context menu that has opened stays where it is when the view runs again (a new
    /// exchange, a hover that changes state) and when the pointer goes down its items: the
    /// entrance does not replay under the pointer.
    #[test]
    fn an_open_context_menu_holds_its_place_through_view_runs_and_hovers() {
        let temp = tempfile::tempdir().unwrap();
        let dir = create_workspace_dir(&temp.path().join("w"), "W").unwrap();
        let mut rt = Runtime::new(
            App::new(&dir, true),
            crate::view,
            (1280.0, 800.0),
            1.0,
            false,
        );
        crate::setup(&mut rt, true);
        for _ in 0..10 {
            rt.advance(0.1);
        }
        let tab = rt.rect_of("shell-tab-1").unwrap();
        assert!(rt.context_click(tab.x + tab.w / 2.0, tab.y + tab.h / 2.0));
        for _ in 0..20 {
            rt.advance(0.1);
        }
        let menu = "shell-tab-menu:menu";
        let at = rt.rect_of(menu).expect("the menu opened");
        let same = |rt: &mut Runtime<App>, when: &str| {
            let now = rt.rect_of(menu).expect("the menu is still open");
            let moved = (now.x - at.x).abs()
                + (now.y - at.y).abs()
                + (now.w - at.w).abs()
                + (now.h - at.h).abs();
            assert!(
                moved < 0.01,
                "{when}: the menu moved from {at:?} to {now:?}"
            );
        };
        for _ in 0..3 {
            rt.update(|_, _| {});
            rt.advance(0.05);
            same(&mut rt, "after a view run");
        }
        let row = rt.rect_of("shell-tab-menu:menu:0").unwrap();
        rt.pointer_move(row.x + row.w / 2.0, row.y + row.h / 2.0);
        rt.advance(0.05);
        same(&mut rt, "with the pointer on the first item");
        rt.update(|_, _| {});
        rt.advance(0.05);
        same(&mut rt, "a view run under the pointer");
    }
}
