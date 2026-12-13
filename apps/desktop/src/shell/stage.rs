//! The stage under the top bar (React's `.tern-stage` and `SplitTree`): the active tab's split
//! tree drawn as islands with the gutters between them, and the side tab column when tabs go
//! down the side.

use weft::{Align, Cursor, Cx, DragPhase, Edges, El, Justify, Role, col, el, icon, row};

use super::{Axis, Node, icons, topbar};
use crate::App;
use crate::panes::{self, Pane};
use crate::ui::{self, Tokens, space, text};

/// `--side-tabs-width`.
const SIDE_TABS_W: f32 = 184.0;
/// A flush layout's gutter: 4 px with a line down it.
const FLUSH_GUTTER: f32 = space::XS;
/// Between two islands, and between the islands and the window's edges.
const ISLAND_GAP: f32 = space::SM;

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
    (
        (size.0 - 2.0 * pad - side).max(0.0),
        (size.1 - Tokens::of(cx.theme()).bar_h - pad - border).max(0.0),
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
    let tab = app.shell.active_tab()?;
    let (w, h) = find(&tab.root, pane, room(app, cx), gutter_of(app))?;
    let edge = if app.shell.appearance.flush() {
        0.0
    } else {
        2.0
    };
    Some((w - edge, h - edge - Tokens::of(cx.theme()).bar_h - 1.0))
}

fn island(app: &App, cx: &Cx, pane: Pane, focused: bool, alone: bool) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let id = pane.id();
    let flush = app.shell.appearance.flush();
    let radius = if flush { 0.0 } else { tk.radius.island };
    // The header's words and icon sit on the pane inset; its one control, the close button, is
    // a chrome control, its icon one inset from the island's edge.
    let mut bar = row()
        .key(format!("shell-island-{id}-bar"))
        .w_full()
        .h(tk.bar_h)
        .shrink(0.0)
        .pad_start(tk.inset)
        .pad_end(tk.inset - (tk.chrome_h - tk.icon) / 2.0)
        .gap(tk.gap)
        .align(Align::Center)
        .child(icon(pane.icon()).size(tk.icon).color(t.colors.accent).el())
        .child(
            text::body_strong(t, pane.title())
                .tooltip(pane.title())
                .grow(1.0)
                .min_w(0.0),
        );
    if !alone {
        bar = bar.child(
            ui::chrome_button(
                &format!("shell-island-{id}-close"),
                &format!("Close {}", pane.title()),
                icons::close(),
            )
            .on_press(move |s: &mut App, a| s.close_pane(a, pane))
            .build(cx),
        );
    }
    let mut tile = col()
        .key(format!("shell-island-{id}"))
        .role(Role::Group)
        .label(pane.title())
        .w_full()
        .h_full()
        .fill(ui::color::island(t))
        .radius(radius)
        .clip()
        .child(bar)
        .child(ui::divider(t))
        .child(
            col()
                .key(format!("shell-island-{id}-body"))
                .w_full()
                .grow(1.0)
                .h(0.0)
                .min_h(0.0)
                .child(panes::view(pane, app, cx)),
        )
        .on_press(move |s: &mut App| s.shell.focus(pane))
        .on_focus_change(move |s: &mut App, inside| {
            if inside {
                s.shell.focus(pane);
            }
        });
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
        Node::Leaf(p) => island(app, cx, *p, *p == focus, alone),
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
    for at in 0..app.shell.tabs.len() {
        list = list.child(topbar::tab_button(app, cx, at, true));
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
