//! The stage under the top bar (React's `.tern-stage` and `SplitTree`): the active tab's split
//! tree drawn as islands with the gutters between them, and the side tab column when tabs go
//! down the side.

use weft::kit::Grip;
use weft::{
    Act, Align, Cursor, Cx, DragEvent, DragPhase, Edges, El, Justify, Role, col, el, icon, row,
};

use super::{Axis, Node, Zone, icons, topbar};
use crate::App;
use crate::panes::{self, Pane};
use crate::ui::{self, FadeScroll, Tokens, space, text};

/// `--side-tabs-width`.
const SIDE_TABS_W: f32 = 184.0;
/// The Lines look's gutter: the hairline itself, so two panes share an edge.
const FLUSH_GUTTER: f32 = 1.0;
/// How far the grab area of a flush gutter reaches on each side of its line.
const FLUSH_GRAB: f32 = space::XS;
/// The accent rule under the focused pane's header in a split, in the Lines look.
const FOCUS_RULE: f32 = 2.0;
/// The slim opacity of an unfocused pane when the person dims them.
const DIMMED_OPACITY: f32 = 0.6;
/// The close button's glyph, smaller than the top bar's icons; its hit area is chrome high.
const CLOSE_GLYPH: f32 = 12.0;
/// The grip's width (`.tn-grip`); it is chrome high, like the close button.
const GRIP_W: f32 = 34.0;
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

/// The room the islands share, the window less the top bar, the stage's padding and the side
/// tab column.
fn room(app: &App, cx: &Cx) -> (f32, f32) {
    let size = cx.size();
    let a = &app.shell.appearance;
    let pad = edge_gap(app);
    let side = files_w(app)
        + if a.tabs == super::appearance::TabsPlace::Side {
            SIDE_TABS_W + pad.max(pane_gap(app))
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

/// Between two islands (Settings › Appearance › Pane gap).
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
        .label("Resize files panel")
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
    fn of(app: &App, cx: &Cx, pane: Pane, many: bool) -> Header {
        if app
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

fn find(node: &Node, pane: Pane, size: (f32, f32), gutter: f32) -> Option<(f32, f32)> {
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
pub fn pane_body_size(app: &App, cx: &Cx, pane: Pane) -> Option<(f32, f32)> {
    let (w, h) = island_size(app, cx, pane)?;
    let edge = island_edge(app);
    let find = super::find::bar_height(app, cx, pane);
    let many = !matches!(app.shell.active_tab()?.root, Node::Leaf(_));
    let header = Header::of(app, cx, pane, many).height(Tokens::of(cx.theme()).bar_h);
    Some((w - edge, h - edge - header - find))
}

/// The width of `pane`'s body, when it is in view: [`pane_body_size`] without the height,
/// which alone depends on the find bar (and its matching).
pub fn pane_body_width(app: &App, cx: &Cx, pane: Pane) -> Option<f32> {
    island_size(app, cx, pane).map(|(w, _)| w - island_edge(app))
}

fn island_size(app: &App, cx: &Cx, pane: Pane) -> Option<(f32, f32)> {
    let tab = app.shell.active_tab()?;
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
    Pane(Pane),
    /// A tab, by the top bar's strip or the side column.
    Tab(u32),
}

/// What is being dragged over the stage, while something is.
fn held(cx: &Cx) -> Option<Held> {
    let d = cx.drag()?;
    if let Some(pane) = d.payload.strip_prefix(PANE_PAYLOAD).and_then(Pane::from_id) {
        return Some(Held::Pane(pane));
    }
    d.payload
        .strip_prefix(topbar::TAB_PAYLOAD)
        .and_then(|id| id.parse().ok())
        .map(Held::Tab)
}

/// The island header's sub-tabs (`panes::subtabs`), in the kit's sub-tab bar.
fn subtab_strip(app: &App, cx: &Cx, pane: Pane) -> Option<El<App>> {
    let tabs = panes::subtabs(app, pane);
    if tabs.is_empty() {
        return None;
    }
    Some(ui::subtab_bar(
        cx,
        &format!("shell-island-{}-subtabs", pane.id()),
        &format!("{} sections", pane.title()),
        tabs,
        move |s, a, i| panes::select_subtab(s, a, pane, i),
    ))
}

/// The six-dot handle a pane is dragged by, shown while the pointer is on its island.
fn grip(cx: &Cx, pane: Pane) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    row()
        .key(format!("shell-island-{}-grip", pane.id()))
        .role(Role::Button)
        .label(format!("Move {}", pane.title()))
        .tooltip("Drag to move")
        .w(GRIP_W)
        .h(tk.chrome_h)
        .shrink(0.0)
        .radius(tk.radius.control)
        .align(Align::Center)
        .justify(Justify::Center)
        .cursor(Cursor::Grab)
        .hover_fill(ui::color::hover(t))
        .child(Grip::horizontal().build(cx))
        .draggable(format!("{PANE_PAYLOAD}{}", pane.id()))
        .show_on_hover()
}

/// Where a held pane lands on `target`: one drop target per zone, and the place it would take
/// lit under the one the pointer is over. A held tab docks on an edge only (it has no pane to
/// swap with).
fn drop_layer(cx: &Cx, target: Pane, size: (f32, f32), held: Held) -> El<App> {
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
                        .and_then(Pane::from_id)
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

fn island(app: &App, cx: &Cx, pane: Pane, focused: bool, many: bool, size: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = pane.id();
    let flush = app.shell.appearance.flush();
    let radius = if flush { 0.0 } else { tk.radius.island };
    let (head_icon, head_title) = match pane.group() {
        Some(g) => (g.icon(), g.title()),
        None => (pane.icon(), pane.title()),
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
    if header == Header::Full {
        bar = bar
            .child(
                icon(head_icon)
                    .size(tk.icon)
                    .color(t.colors.accent)
                    .el()
                    .shrink(0.0),
            )
            .child(
                text::body_strong(t, head_title)
                    .key(format!("shell-island-{id}-name"))
                    .max_lines(1)
                    .tooltip(head_title)
                    .min_w(0.0)
                    .shrink(1.0),
            );
    }
    if let Some(strip) = subtab_strip(app, cx, pane) {
        if header == Header::Full {
            bar = bar.child(
                el().w(1.0)
                    .h(space::LG)
                    .shrink(0.0)
                    .fill(ui::color::hairline(t)),
            );
        }
        // The sections scroll sideways when the island is narrow.
        bar = bar.child(strip.shrink(1.0).min_w(0.0));
    }
    bar = bar.child(el().grow(1.0).min_w(0.0));
    bar = bar.children(
        panes::header_actions(app, cx, pane)
            .into_iter()
            .map(|a| a.shrink(0.0)),
    );
    if many && header == Header::Full {
        bar = bar.child(grip(cx, pane));
        bar = bar.child(
            ui::pill_close_button(
                cx,
                &format!("shell-island-{id}-close"),
                &format!("Close {head_title}"),
                tk.chrome_h,
                icons::close(),
            )
            .tooltip(format!("Close {head_title}"))
            .on_press_with(move |s: &mut App, a| s.close_pane(a, pane)),
        );
    }
    let mut body = col()
        .key(format!("shell-island-{id}-body"))
        .w_full()
        .grow(1.0)
        .h(0.0)
        .min_h(0.0);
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
                s.shell.focus(pane);
            }
        })
        .on_focus_change(move |s: &mut App, inside| {
            if inside {
                s.shell.focus(pane);
            }
        });
    // In Lines the focused pane of a split has no box: a rule of the accent on its header's
    // bottom edge marks it.
    if flush && many && focused && header != Header::None {
        tile = tile.child(
            el().key(format!("shell-island-{id}-focus"))
                .absolute()
                .left(0.0)
                .top(tk.bar_h + 1.0 - FOCUS_RULE)
                .w_full()
                .h(FOCUS_RULE)
                .fill(t.colors.accent),
        );
    }
    match held(cx) {
        Some(Held::Pane(held)) if held == pane => tile = tile.opacity(HELD_OPACITY),
        Some(held @ Held::Pane(_)) => tile = tile.child(drop_layer(cx, pane, size, held)),
        // A tab held over its own islands has nothing to dock to.
        Some(held @ Held::Tab(id)) if app.shell.active_tab().is_some_and(|t| t.id != id) => {
            tile = tile.child(drop_layer(cx, pane, size, held));
        }
        _ => {}
    }
    if app.shell.appearance.dim_unfocused && many && !focused {
        tile = tile.opacity(DIMMED_OPACITY);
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
    tile.selected(edged)
}

fn gutter(app: &App, cx: &Cx, id: u32, axis: Axis, span: f32) -> El<App> {
    let t = cx.theme();
    let size = gutter_of(app);
    let flush = app.shell.appearance.flush();
    let mut pill = el().radius(1.0).fill(t.colors.accent);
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
    .label(format!("Resize split {}", axis.label()))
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

fn node(app: &App, cx: &Cx, n: &Node, size: (f32, f32), focus: Pane, alone: bool) -> El<App> {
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
    let mut list = col()
        .role(Role::TabList)
        .label("Workspace tabs")
        .w(SIDE_TABS_W)
        .shrink(0.0)
        .h_full()
        .gap(space::XXS)
        .fade_scroll_y(cx, "shell-side-tabs", ui::Surface::Page);
    for item in topbar::tab_items(app, cx, true) {
        list = list.child(item);
    }
    list.child(
        topbar::end_zone(cx, "shell-side-tabs-end", true)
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
            "The workspace did not open",
            Some(error),
            Some(
                ui::button(
                    cx,
                    "shell-open-error-switch",
                    "Switch or Create Workspace…",
                    ui::Kind::Primary,
                )
                .on_press(|s: &mut App, _| s.open_workspace_gate())
                .build(cx),
            ),
        )
    } else if let Some(tab) = app.shell.active_tab() {
        let alone = matches!(tab.root, Node::Leaf(_));
        col()
            .key("shell-tab-panel")
            .role(Role::TabPanel)
            .label(tab.title_in(app))
            .w_full()
            .h_full()
            .child(node(app, cx, &tab.root, room(app, cx), tab.focus, alone))
    } else {
        ui::empty_state(
            cx,
            "shell-no-tabs",
            "No pane open",
            Some("Open one with + or ⌘K."),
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
    if a.tabs == super::appearance::TabsPlace::Side {
        stage = stage
            .child(side_tabs(app, cx))
            .child(el().w(pad.max(pane_gap(app))).shrink(0.0));
    }
    stage.child(col().grow(1.0).w(0.0).min_w(0.0).h_full().child(body))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use weft::Runtime;

    use crate::App;
    use crate::backend::workspace_catalog::create_workspace_dir;

    /// A window with a split of History and Repeater in the look `parts`.
    fn split_window(parts: crate::ui::tokens::Parts) -> (tempfile::TempDir, Runtime<App>) {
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
        use crate::ui::tokens::Parts;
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

    /// A pane 300 px wide keeps its name, cut, and its handle and close button, all inside it.
    #[test]
    fn a_narrow_pane_keeps_a_cut_name_and_its_handle() {
        let (_t, mut rt) = narrow_window(600.0);
        for pane in ["history", "repeater"] {
            let island = rt.rect_of(&format!("shell-island-{pane}")).unwrap();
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
