//! The stage under the top bar (React's `.tern-stage` and `SplitTree`): the active tab's split
//! tree drawn as islands with the gutters between them, and the side tab column when tabs go
//! down the side.

use weft::kit::Grip;
use weft::{
    Act, Align, Cursor, Cx, DragPhase, Edges, El, Justify, KeyEvent, Role, col, el, icon, row,
};

use super::{Axis, Node, Zone, icons, topbar};
use crate::App;
use crate::panes::{self, Pane};
use crate::ui::{self, Tokens, space, text};

/// `--side-tabs-width`.
const SIDE_TABS_W: f32 = 184.0;
/// A flush layout's gutter: 4 px with a line down it.
const FLUSH_GUTTER: f32 = space::XS;
/// Between two islands, and between the islands and the window's edges.
const ISLAND_GAP: f32 = space::SM;
/// A sub-tab is at least this wide, so a short label is still a target.
const SUBTAB_MIN_W: f32 = 32.0;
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
    let pad = if a.flush() { 0.0 } else { ISLAND_GAP };
    let side = if a.tabs == super::appearance::TabsPlace::Side {
        SIDE_TABS_W + pad.max(ISLAND_GAP)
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

fn gutter_of(app: &App) -> f32 {
    if app.shell.appearance.flush() {
        FLUSH_GUTTER
    } else {
        ISLAND_GAP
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
    Some((
        w - edge,
        h - edge - Tokens::of(cx.theme()).bar_h - 1.0 - find,
    ))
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

/// The pane being dragged by its grip, while one is.
fn held_pane(cx: &Cx) -> Option<Pane> {
    cx.drag()
        .and_then(|d| d.payload.strip_prefix(PANE_PAYLOAD).and_then(Pane::from_id))
}

/// The island header's sub-tabs (`panes::subtabs`): underlined words on the header's
/// hairline, scrolled sideways when they do not fit, an edge that cuts one fading.
fn subtab_strip(app: &App, cx: &Cx, pane: Pane) -> Option<El<App>> {
    let tabs = panes::subtabs(app, pane);
    if tabs.is_empty() {
        return None;
    }
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = pane.id();
    let scroll_key = format!("shell-island-{id}-subtabs");
    let keys: Vec<String> = tabs.iter().map(|tab| tab.key.clone()).collect();
    let count = tabs.len();
    let active = tabs.iter().position(|tab| tab.active);
    let mut strip = row()
        .role(Role::TabList)
        .label(format!("{} sections", pane.title()))
        .h(tk.chrome_h)
        .align(Align::Stretch);
    for (i, tab) in tabs.into_iter().enumerate() {
        let ink = if tab.active {
            t.colors.text_strong
        } else {
            t.colors.text_muted
        };
        let mut words = row()
            .gap(space::XS)
            .align(Align::Center)
            .child(text::label(t, tab.label.as_str()).color(ink));
        if let Some(n) = tab.count {
            words = words.child(text::label(t, n.to_string()).tabular_nums());
        }
        let mut cell = col()
            .key(tab.key.as_str())
            .role(Role::Tab)
            .label(tab.label.as_str())
            .selected(tab.active)
            .a11y_position(i, count)
            .h_full()
            .min_w(SUBTAB_MIN_W)
            .shrink(0.0)
            .pad_xy(space::SM, 0.0)
            .align(Align::Center)
            .justify(Justify::Center)
            .cursor(Cursor::Pointer)
            .radius(tk.radius.control)
            .hover_fill(ui::color::hover(t))
            .child(words)
            .on_press_with(move |s: &mut App, a| panes::select_subtab(s, a, pane, i));
        if tab.active {
            cell = cell.focusable().focus_ring(t.colors.focus_ring).child(
                // A chrome-high tab centred in the header: its underline reaches down to the
                // header's hairline.
                el().absolute()
                    .left(0.0)
                    .right(0.0)
                    .bottom(-(tk.bar_h - tk.chrome_h) / 2.0)
                    .h(space::XXS)
                    .fill(t.colors.accent),
            );
        }
        strip = strip.child(cell);
    }
    let from = keys.iter().position(|k| cx.is_focused(k)).or(active);
    let strip = strip.on_key_with(move |s: &mut App, a: &mut Act, ev: &KeyEvent| {
        let to = match (ev.key.as_str(), from) {
            ("ArrowRight", Some(i)) if i + 1 < count => i + 1,
            ("ArrowLeft", Some(i)) if i > 0 => i - 1,
            ("Home", _) => 0,
            ("End", _) => count - 1,
            _ => return false,
        };
        panes::select_subtab(s, a, pane, to);
        a.focus(keys[to].clone());
        a.scroll_into_view(keys[to].clone());
        true
    });
    let mut scroller = row()
        .key(scroll_key.as_str())
        .min_w(0.0)
        .shrink(1.0)
        .h_full()
        .align(Align::Center)
        .scroll_x()
        .hide_bar_x()
        .child(strip);
    // A tab cut by an edge fades out there, so the cut reads as "more".
    if let Some(st) = cx.scroll(&scroll_key) {
        let surface = ui::color::island(t);
        let fade = |left: f32, angle: f32| {
            el().absolute()
                .left(left)
                .top(0.0)
                .w(space::XL)
                .h(tk.bar_h)
                .linear_gradient(angle, [(0.0, surface), (1.0, surface.with_alpha(0.0))])
        };
        let max = st.content.w - st.viewport.w;
        if st.offset.x > 0.5 {
            scroller = scroller.child(fade(st.offset.x, 90.0));
        }
        if st.offset.x < max - 0.5 {
            scroller = scroller.child(fade(st.offset.x + st.viewport.w - space::XL, 270.0));
        }
    }
    Some(scroller)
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
/// lit under the one the pointer is over.
fn drop_layer(cx: &Cx, target: Pane, size: (f32, f32)) -> El<App> {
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
    for zone in Zone::ALL {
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
                .on_item_drop(move |s: &mut App, drop| {
                    if let Some(moved) = drop
                        .payload
                        .strip_prefix(PANE_PAYLOAD)
                        .and_then(Pane::from_id)
                    {
                        s.shell.move_pane(moved, target, zone);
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
        .align(Align::Center)
        .child(
            icon(head_icon)
                .size(tk.icon)
                .color(t.colors.accent)
                .el()
                .shrink(0.0),
        )
        .child(
            text::body_strong(t, head_title)
                .tooltip(head_title)
                .shrink(0.0),
        );
    if let Some(strip) = subtab_strip(app, cx, pane) {
        bar = bar
            .child(
                el().w(1.0)
                    .h(space::LG)
                    .shrink(0.0)
                    .fill(ui::color::hairline(t)),
            )
            .child(strip);
    }
    bar = bar.child(el().grow(1.0).min_w(0.0));
    if many {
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
        .child(bar)
        .child(ui::divider(t))
        .child(body)
        .on_press(move |s: &mut App| s.shell.focus(pane))
        .on_focus_change(move |s: &mut App, inside| {
            if inside {
                s.shell.focus(pane);
            }
        });
    match held_pane(cx) {
        Some(held) if held == pane => tile = tile.opacity(HELD_OPACITY),
        Some(_) => tile = tile.child(drop_layer(cx, pane, size)),
        None => {}
    }
    if !flush {
        // `.tern-tile.focused`: the edge in `--border-focus`.
        let edge = if focused {
            ui::color::island_focus(t)
        } else {
            ui::color::island_line(t)
        };
        tile = tile.border(1.0, edge);
    }
    tile.selected(focused)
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
    let mut g = match axis {
        Axis::Right => row().w(size).h_full().cursor(Cursor::ResizeX),
        Axis::Down => col().h(size).w_full().cursor(Cursor::ResizeY),
    }
    .key(format!("shell-gutter-{id}"))
    .role(Role::Separator)
    .label(format!("Resize split {}", axis.label()))
    .shrink(0.0)
    .align(Align::Center)
    .justify(Justify::Center)
    .child(pill)
    .on_drag(move |s: &mut App, e| match e.phase {
        DragPhase::Start => s.shell.start_drag(id),
        DragPhase::Move => s.shell.drag_to(
            match axis {
                Axis::Right => e.dx,
                Axis::Down => e.dy,
            } / span,
        ),
        DragPhase::End => s.shell.drag = None,
    });
    if flush {
        let line = el().fill(ui::color::hairline(t)).absolute();
        g = g.child(match axis {
            Axis::Right => line.w(1.0).h_full().left(0.0).top(0.0),
            Axis::Down => line.h(1.0).w_full().left(0.0).top(0.0),
        });
    }
    g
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
        .key("shell-side-tabs")
        .role(Role::TabList)
        .label("Workspace tabs")
        .w(SIDE_TABS_W)
        .shrink(0.0)
        .h_full()
        .gap(space::XXS)
        .scroll_y();
    for item in topbar::tab_items(app, cx, true) {
        list = list.child(item);
    }
    list
}

/// The stage: the active tab's islands, or what stands in for them.
pub fn stage(app: &App, cx: &Cx) -> El<App> {
    let t = cx.theme();
    let a = &app.shell.appearance;
    let pad = if a.flush() { 0.0 } else { ISLAND_GAP };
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
            .label(tab.title())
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
    if a.tabs == super::appearance::TabsPlace::Side {
        stage = stage
            .child(side_tabs(app, cx))
            .child(el().w(pad.max(ISLAND_GAP)).shrink(0.0));
    }
    stage.child(col().grow(1.0).w(0.0).min_w(0.0).h_full().child(body))
}
