//! The graph canvas: a dot grid that moves with the graph, the nodes and edges in sight, a
//! legend and the zoom controls floating over its corners.
//!
//! A frame builds what is in sight and nothing else. Beyond [`DETAIL_MIN`] a node is an element
//! (label, mark, press, menu), made only for the nodes the view shows; below it, where labels
//! cannot be read, the graph is a mark per node in one path per kind, made once for the
//! graph and moved with the stage, and a click is worked out from where it landed.

use std::rc::Rc;
use std::sync::Arc;

use weft::{
    Act, Align, Builtin, Cap, ContextEvent, Cursor, Cx, DragEvent, El, GestureEvent, GestureKind,
    KeyEvent, Path, Point, Rect, Role, WheelEvent, col, el, path, row,
};

use super::model::{Group, NODE_H, NODE_W};
use super::scene::{EDGE_STYLES, Scene, wire};
use super::viewport::{NUDGE, STEP, Viewport};
use super::{asset_message, group_color, marker, open_menu};
use crate::App;
use ui::{self, Kind, Tokens, color, space, text as role};

/// Under this scale a node is a mark, not an element with a label.
pub const DETAIL_MIN: f32 = 0.5;
/// How far past the view, view px, a node or an edge is still built, so a pan shows no gap.
const CULL_MARGIN: f32 = 96.0;
/// The distance between dots, content px.
const DOT_GRID: f32 = 24.0;
/// The dots are there while their screen spacing is at least this, and full at twice it.
const DOT_FADE_FROM: f32 = 7.0;
const DOT_SIZE: f32 = 1.75;
/// What a wire's width is on the screen, px, whatever the scale.
const WIRE_PX: f32 = 1.25;
const WIRE_LIT_PX: f32 = 2.0;

/// The dash of each line style, px on the screen: solid, dashed, dotted, dash and dot, long dash.
const DASHES: [&[f32]; EDGE_STYLES] = [
    &[],
    &[7.0, 4.0],
    &[0.01, 4.5],
    &[9.0, 4.0, 0.01, 4.0],
    &[14.0, 5.0],
];

/// One canvas's inputs.
pub struct Canvas<'a> {
    pub key: &'a str,
    pub label: &'a str,
    pub scene: Rc<Scene>,
    pub groups: &'a [Group],
    pub selected: Option<&'a str>,
    pub viewport: &'a Viewport,
    pub get: fn(&mut App) -> &mut Viewport,
    pub select: fn(&mut App, String),
    /// The room the canvas has (its box, estimated from the pane's: events carry the real one).
    pub view: (f32, f32),
    pub legend_open: bool,
    /// A node with a request has the message menu on a right click.
    pub menu: bool,
}

/// The keys of the canvas that work with the pointer anywhere in the pane: Cmd and + − 0.
/// `plain` adds the unmodified ones (+ − 0 F fit, arrows pan) for a focused canvas.
pub fn keys(
    get: fn(&mut App) -> &mut Viewport,
    content: (f32, f32),
    view: (f32, f32),
    plain: bool,
) -> impl Fn(&mut App, &mut Act, &KeyEvent) -> bool + 'static {
    move |app, _, ev| {
        let cmd = ev.mods.cmd || ev.mods.ctrl;
        if ev.mods.alt || (!cmd && !plain) {
            return false;
        }
        let vp = get(app);
        match (ev.key.as_str(), cmd) {
            ("+" | "=", _) => vp.zoom_by(STEP, content, view),
            ("-" | "_", _) => vp.zoom_by(1.0 / STEP, content, view),
            ("0", true) => vp.reset(content, view),
            ("0" | "f" | "F", false) => vp.fit(),
            ("ArrowLeft", false) => vp.pan_by(NUDGE, 0.0, content, view),
            ("ArrowRight", false) => vp.pan_by(-NUDGE, 0.0, content, view),
            ("ArrowUp", false) => vp.pan_by(0.0, NUDGE, content, view),
            ("ArrowDown", false) => vp.pan_by(0.0, -NUDGE, content, view),
            _ => return false,
        }
        true
    }
}

/// A path of the graph's content, drawn in the stage's units.
fn stroked(
    p: impl Into<Arc<Path>>,
    content: (f32, f32),
    ink: weft::Color,
    px: f32,
    scale: f32,
    style: usize,
) -> El<App> {
    let dash: Vec<f32> = DASHES[style.min(EDGE_STYLES - 1)]
        .iter()
        .map(|d| d / scale)
        .collect();
    let line = path(p)
        .view_box(Rect::new(0.0, 0.0, content.0, content.1))
        .path_stroke(ink, px / scale)
        .stroke_cap(Cap::Round)
        .size(content.0, content.1)
        .absolute()
        .left(0.0)
        .top(0.0);
    if dash.is_empty() {
        line
    } else {
        line.stroke_dash(dash)
    }
}

impl super::State {
    /// The dots of a canvas `view` big at spacing `grid` (px), one path of rows of dots that
    /// pans by being moved: kept for as long as the spacing and the view stay the same.
    fn dot_pattern(&self, grid: f32, view: (f32, f32)) -> (Arc<Path>, (f32, f32)) {
        let key = (grid.to_bits(), view.0.to_bits(), view.1.to_bits());
        let mut cache = self.dots.borrow_mut();
        if let Some((_, p, size)) = cache.as_ref().filter(|(k, ..)| *k == key) {
            return (Arc::clone(p), *size);
        }
        let cols = (view.0 / grid).ceil() as usize + 2;
        let rows = (view.1 / grid).ceil() as usize + 2;
        let size = (cols as f32 * grid, rows as f32 * grid);
        let mut p = Path::new();
        for r in 0..rows {
            let y = r as f32 * grid;
            p.move_to(Point::new(0.0, y));
            p.line_to(Point::new(size.0, y));
        }
        let p = Arc::new(p);
        *cache = Some((key, Arc::clone(&p), size));
        (p, size)
    }
}

/// The dot grid: lattice points of the content, at the frame's scale, fading out as they
/// crowd. `None` when they have faded away.
fn dots(app: &App, cx: &Cx, frame: &super::viewport::Frame, view: (f32, f32)) -> Option<El<App>> {
    let grid = DOT_GRID * frame.scale;
    if grid < DOT_FADE_FROM {
        return None;
    }
    let t = cx.theme();
    let fade = ((grid - DOT_FADE_FROM) / DOT_FADE_FROM).clamp(0.0, 1.0);
    let (pattern, size) = app.graph.dot_pattern(grid, view);
    // The lattice point of the content (0, 0) is at `origin`; dots repeat every `grid`.
    let origin = (
        view.0 * 0.5 - frame.scale * frame.focus.0,
        view.1 * 0.5 - frame.scale * frame.focus.1,
    );
    Some(
        path(pattern)
            .key("graph-dots")
            .view_box(Rect::new(0.0, 0.0, size.0, size.1))
            .path_stroke(t.colors.text_muted.with_alpha(0.34 * fade), DOT_SIZE)
            .stroke_cap(Cap::Round)
            .stroke_dash(vec![0.01, grid - 0.01])
            .size(size.0, size.1)
            .absolute()
            .left(origin.0.rem_euclid(grid) - grid)
            .top(origin.1.rem_euclid(grid) - grid),
    )
}

/// A graph canvas: drag pans, a pinch or Cmd+scroll zooms about the pointer, scroll pans, the
/// keys + − 0 zoom, fit and arrows move it. The viewport is keyed `<key>`, its buttons
/// `<key>:out`, `:reset` (100 %), `:in` and `:fit`.
pub fn canvas(app: &App, cx: &Cx, c: Canvas<'_>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let scene = Rc::clone(&c.scene);
    let content = scene.content();
    let view = c.view;
    let frame = c.viewport.frame(content, view);
    let get = c.get;
    let pct = (frame.scale * 100.0).round() as i32;
    let overview = frame.scale < DETAIL_MIN;
    let (l, tp, r, bt) = frame.visible(view, CULL_MARGIN);

    let mut stage_content = el().size(content.0, content.1).shrink(0.0);

    // Edges first, the chosen node's on top in the accent.
    let quiet_ink = t.colors.text_muted.with_alpha(0.6);
    let mut lit = Path::new();
    let layout = &scene.layout;
    let selected_id = c.selected;
    let mut kind_paths: Vec<Path> = if overview {
        Vec::new()
    } else {
        vec![Path::new(); scene.kinds.len()]
    };
    for (i, e) in layout.edges.iter().enumerate() {
        let on = selected_id.is_some_and(|s| s == e.source || s == e.target);
        if on {
            wire(&mut lit, e);
        } else if !overview {
            let (el_, et, er, eb) = scene.edge_bounds[i];
            if er >= l && el_ <= r && eb >= tp && et <= bt {
                wire(&mut kind_paths[scene.edge_kind[i]], e);
            }
        }
    }
    if overview {
        for (k, p) in scene.overview_edges.iter().enumerate() {
            stage_content = stage_content.child(stroked(
                Arc::clone(p),
                content,
                quiet_ink,
                WIRE_PX,
                frame.scale,
                scene.kinds[k].style,
            ));
        }
    } else {
        for (k, p) in kind_paths.into_iter().enumerate() {
            if !p.is_empty() {
                stage_content = stage_content.child(stroked(
                    p,
                    content,
                    quiet_ink,
                    WIRE_PX,
                    frame.scale,
                    scene.kinds[k].style,
                ));
            }
        }
    }
    if !lit.is_empty() {
        stage_content = stage_content.child(stroked(
            lit,
            content,
            t.colors.accent,
            WIRE_LIT_PX,
            frame.scale,
            0,
        ));
    }

    if overview {
        for (g, p) in &scene.overview_nodes {
            let ink = group_color(t, &c.groups[*g]).with_alpha(0.85);
            stage_content = stage_content.child(
                path(Arc::clone(p))
                    .view_box(Rect::new(0.0, 0.0, content.0, content.1))
                    .path_fill(ink)
                    .size(content.0, content.1)
                    .absolute()
                    .left(0.0)
                    .top(0.0),
            );
        }
        if let Some(&i) = selected_id.and_then(|id| scene.index.get(id)) {
            let n = &layout.nodes[i];
            let mut ring = Path::new();
            super::scene::mark(&mut ring, n);
            stage_content = stage_content.child(stroked(
                ring,
                content,
                t.colors.accent,
                WIRE_LIT_PX + 1.0,
                frame.scale,
                0,
            ));
        }
    } else {
        for (i, n) in layout.nodes.iter().enumerate() {
            if n.x + NODE_W < l || n.x > r || n.y + NODE_H < tp || n.y > bt {
                continue;
            }
            let chosen = selected_id == Some(n.id.as_str());
            let group = c.groups.get(n.group).copied().unwrap_or(c.groups[0]);
            let id = n.id.clone();
            let menu_id = n.id.clone();
            let select = c.select;
            let mut node = row()
                .key(format!("{}-node-{i}", c.key))
                .role(Role::Button)
                .label(n.label.clone())
                .absolute()
                .left(n.x)
                .top(n.y)
                .size(NODE_W, NODE_H)
                .pad_xy(space::SM, 0.0)
                .gap(space::SM)
                .align(Align::Center)
                .radius(tk.radius.control)
                .fill(if chosen {
                    color::selection(t)
                } else {
                    t.colors.raised
                })
                .border(
                    if chosen { 1.5 } else { 1.0 },
                    if chosen {
                        t.colors.accent
                    } else {
                        t.colors.line
                    },
                )
                .hover_fill(color::selection(t))
                .cursor(Cursor::Pointer)
                .tooltip(n.label.clone())
                .on_press_with(move |app: &mut App, act| {
                    select(app, id.clone());
                    act.focus("graph-detail-close");
                })
                .child(marker(t, &group))
                .child(
                    role::label(t, n.label.clone())
                        .color(t.colors.text_strong)
                        .max_lines(1)
                        .w(0.0)
                        .grow(1.0),
                );
            if c.menu && n.menu {
                node = node.on_context_menu_with(move |app: &mut App, _, ev: ContextEvent| {
                    select(app, menu_id.clone());
                    if let Some(msg) = asset_message(app, &menu_id) {
                        open_menu(app, msg, ev);
                    }
                });
            }
            stage_content = stage_content.child(node);
        }
    }

    let shift = frame.stage_shift(content);
    let stage = el()
        .w_full()
        .h_full()
        .center()
        .translate(shift.0, shift.1)
        .scale(frame.scale)
        .child(stage_content);

    let click_scene = Rc::clone(&scene);
    let click_select = c.select;
    let pinch_at = |app: &App, view: (f32, f32)| {
        app.graph
            .pointer
            .map_or((view.0 * 0.5, view.1 * 0.5), |(at, _)| at)
    };
    let mut canvas = el()
        .key(c.key)
        .role(Role::Group)
        .label(c.label)
        .value_text(format!("{pct}%"))
        .w_full()
        .h_full()
        .clip()
        .focusable()
        .focus_ring(t.colors.focus_ring)
        .cursor(Cursor::Grab)
        .on_drag_with(move |app: &mut App, _, ev: DragEvent| {
            let actual = (ev.size.w, ev.size.h);
            let Some(at) = get(app).drag(ev, content, actual) else {
                return;
            };
            let f = get(app).frame(content, actual);
            if f.scale < DETAIL_MIN
                && let Some(n) = click_scene.node_at(f.to_content((at.x, at.y), actual))
            {
                click_select(app, n.id.clone());
            }
        })
        .on_wheel_with(move |app: &mut App, _, ev: WheelEvent| get(app).wheel(&ev, content))
        .on_pointer_move_with(move |app: &mut App, act: &mut Act, at: Point| {
            if let Some(size) = act.box_size() {
                app.graph.pointer = Some(((at.x, at.y), (size.w, size.h)));
            }
            act.view_unchanged();
        })
        .on_gesture_with(move |app: &mut App, _, ev: &GestureEvent| {
            if ev.kind == GestureKind::Pinch && ev.scale.is_finite() && ev.scale > 0.0 {
                let size = app.graph.pointer.map_or(view, |(_, size)| size);
                let at = pinch_at(app, size);
                get(app).zoom_at(ev.scale, at, content, size);
            }
        })
        .on_key_with(keys(get, content, view, true));
    if let Some(grid) = dots(app, cx, &frame, view) {
        canvas = canvas.child(grid);
    }
    canvas
        .child(stage)
        .child(legend(app, cx, &c))
        .child(hud(cx, &c, pct, content, view))
}

/// The floating zoom controls at the bottom right.
fn hud(cx: &Cx, c: &Canvas<'_>, pct: i32, content: (f32, f32), view: (f32, f32)) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let get = c.get;
    let key = c.key;
    row()
        .key(format!("{key}-controls"))
        .absolute()
        .right(space::SM)
        .bottom(space::SM)
        .pad(space::XXS)
        .gap(space::XXS)
        .align(Align::Center)
        .fill(t.colors.raised)
        .border(1.0, t.colors.line)
        .radius(tk.radius.control)
        .child(
            ui::icon_button(
                cx,
                &format!("{key}:out"),
                cx.text("graph.zoom.out"),
                Builtin::Minus,
            )
            .on_press(move |app: &mut App, _| get(app).zoom_by(1.0 / STEP, content, view))
            .build(cx)
            .tooltip(cx.text("graph.zoom.out_tip")),
        )
        .child(
            ui::button(cx, &format!("{key}:reset"), &format!("{pct}%"), Kind::Quiet)
                .on_press(move |app: &mut App, _| get(app).reset(content, view))
                .build(cx)
                .w(60.0)
                .tooltip(cx.text("graph.zoom.reset_tip")),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("{key}:in"),
                cx.text("graph.zoom.in"),
                Builtin::Plus,
            )
            .on_press(move |app: &mut App, _| get(app).zoom_by(STEP, content, view))
            .build(cx)
            .tooltip(cx.text("graph.zoom.in_tip")),
        )
        .child(
            ui::icon_button(
                cx,
                &format!("{key}:fit"),
                cx.text("graph.fit"),
                Builtin::Expand,
            )
            .on_press(move |app: &mut App, _| get(app).fit())
            .build(cx)
            .tooltip(cx.text("graph.fit_tip")),
        )
}

/// A sample of a line style, as the legend shows it.
fn swatch(t: &weft::Theme, style: usize) -> El<App> {
    let mut p = Path::new();
    p.move_to(Point::new(1.0, 4.0));
    p.line_to(Point::new(31.0, 4.0));
    let line = path(p)
        .view_box(Rect::new(0.0, 0.0, 32.0, 8.0))
        .path_stroke(t.colors.text_muted.with_alpha(0.8), WIRE_PX + 0.25)
        .stroke_cap(Cap::Round)
        .size(32.0, 8.0)
        .shrink(0.0);
    let dash = DASHES[style.min(EDGE_STYLES - 1)];
    if dash.is_empty() {
        line
    } else {
        line.stroke_dash(dash.to_vec())
    }
}

/// The legend over the canvas's top left, collapsible: the groups of node in the graph, in the
/// marks they are drawn with (a press hides or shows the group), and the kinds of edge drawn,
/// in their lines.
fn legend(app: &App, cx: &Cx, c: &Canvas<'_>) -> El<App> {
    let t = cx.theme();
    let tk = Tokens::of(t);
    let key = c.key;
    let toggle_key = format!("{key}-legend-toggle");
    let open = c.legend_open;
    let toggle = ui::button(cx, &toggle_key, cx.text("graph.legend.title"), Kind::Quiet)
        .icon(if open {
            Builtin::ChevronDown
        } else {
            Builtin::ChevronRight
        })
        .on_press(move |app: &mut App, _| app.graph.set_legend(!open))
        .build(cx)
        .tooltip(cx.text(if open {
            "graph.legend.hide"
        } else {
            "graph.legend.show"
        }));
    let panel = col()
        .key(format!("{key}-legend"))
        .absolute()
        .left(space::SM)
        .top(space::SM);
    // Folded, the legend is its button alone; open, the button and the lists share a panel.
    if !open {
        return panel.child(toggle);
    }
    let mut body = col().pad_xy(space::XS, space::XS).gap(space::XXS);
    for (g, on) in app.graph.legend_groups() {
        let group = &c.groups[g];
        let mut line = row()
            .key(format!("{key}-legend-node-{g}"))
            .role(Role::Button)
            .label(cx.format(
                if on {
                    "graph.legend.hide_group"
                } else {
                    "graph.legend.show_group"
                },
                &[("group", &cx.text(group.key))],
            ))
            .selected(on)
            .h(tk.row_h)
            .pad_xy(space::SM, 0.0)
            .gap(space::SM)
            .align(Align::Center)
            .radius(tk.radius.control)
            .hover_fill(color::hover(t))
            .cursor(Cursor::Pointer)
            .focusable()
            .focus_ring(t.colors.focus_ring)
            .on_press_with(move |app: &mut App, _| {
                app.graph.toggle_group(g);
                super::rebuild(app);
            })
            .child(marker(t, group))
            .child(role::label(t, cx.text(group.key)));
        if !on {
            line = line.opacity(0.4);
        }
        body = body.child(line);
    }
    if !c.scene.kinds.is_empty() {
        body = body.child(ui::divider(t).margin_edges(weft::Edges {
            top: space::XXS,
            bottom: space::XXS,
            ..weft::Edges::default()
        }));
        for (i, kind) in c.scene.kinds.iter().enumerate() {
            body = body.child(
                row()
                    .key(format!("{key}-legend-edge-{i}"))
                    .h(tk.row_h)
                    .pad_xy(space::SM, 0.0)
                    .gap(space::SM)
                    .align(Align::Center)
                    .child(swatch(t, kind.style))
                    .child(
                        role::label(
                            t,
                            if kind.other {
                                cx.text("graph.legend.other").to_string()
                            } else if kind.label == super::scene::LINKED {
                                cx.text("graph.link.linked").to_string()
                            } else {
                                kind.label.clone()
                            },
                        )
                        .color(t.colors.text_muted),
                    ),
            );
        }
    }
    panel
        .pad(space::XXS)
        .gap(space::XXS)
        .fill(t.colors.raised)
        .border(1.0, t.colors.line)
        .radius(tk.radius.control)
        .child(toggle)
        .child(body)
}
