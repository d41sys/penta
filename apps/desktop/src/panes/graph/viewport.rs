//! Where a graph canvas looks: the scale and the content point in the middle of the view,
//! or "fit" (the whole graph in view, worked out again whenever the view changes size).
//!
//! A content point `p` is at `view / 2 + scale * (p - focus)` on the view, so a zoom about a
//! point of the view moves `focus` and nothing else, and a pan moves `focus` by what the
//! pointer moved over the scale.

use weft::{DragEvent, DragPhase, Point, WheelEvent};

/// The smallest scale the zoom buttons and the wheel go to (a fit of a bigger graph may go below).
pub const MIN_SCALE: f32 = 0.02;
/// The largest scale.
pub const MAX_SCALE: f32 = 4.0;
/// What a press of a zoom button, or of +/−, multiplies the scale by.
pub const STEP: f32 = 1.25;
/// The room fit leaves round the graph, px.
pub const FIT_PAD: f32 = 24.0;
/// A drag that moves less than this is a click.
const CLICK_SLOP: f32 = 3.0;
/// How far an arrow key moves the graph, px.
pub const NUDGE: f32 = 48.0;

/// One look at the content.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Frame {
    pub scale: f32,
    /// The content point in the middle of the view.
    pub focus: (f32, f32),
}

impl Frame {
    /// Where the content point `p` is on a view of `view`.
    #[cfg(test)]
    pub fn to_view(self, p: (f32, f32), view: (f32, f32)) -> (f32, f32) {
        (
            view.0 * 0.5 + self.scale * (p.0 - self.focus.0),
            view.1 * 0.5 + self.scale * (p.1 - self.focus.1),
        )
    }

    /// The content point under the view point `at`.
    pub fn to_content(self, at: (f32, f32), view: (f32, f32)) -> (f32, f32) {
        (
            self.focus.0 + (at.0 - view.0 * 0.5) / self.scale,
            self.focus.1 + (at.1 - view.1 * 0.5) / self.scale,
        )
    }

    /// The part of the content a view of `view` shows, `margin` view px more on every side:
    /// `(left, top, right, bottom)`.
    pub fn visible(&self, view: (f32, f32), margin: f32) -> (f32, f32, f32, f32) {
        let (hw, hh) = (
            (view.0 * 0.5 + margin) / self.scale,
            (view.1 * 0.5 + margin) / self.scale,
        );
        (
            self.focus.0 - hw,
            self.focus.1 - hh,
            self.focus.0 + hw,
            self.focus.1 + hh,
        )
    }

    /// How far the content, which a stage lays out centred in the view, is moved to be seen
    /// as this frame says (the stage is scaled about the view's middle first).
    pub fn stage_shift(&self, content: (f32, f32)) -> (f32, f32) {
        (
            self.scale * (content.0 * 0.5 - self.focus.0),
            self.scale * (content.1 * 0.5 - self.focus.1),
        )
    }
}

/// The canvas it takes to open the legend of itself.
pub const LEGEND_ROOM: (f32, f32) = (720.0, 480.0);

/// Whether the legend is open on a canvas of `view`: as the person left it (`legend`), else
/// open where there is room for it beside the graph.
pub fn legend_shown(legend: Option<bool>, view: (f32, f32)) -> bool {
    legend.unwrap_or(view.0 >= LEGEND_ROOM.0 && view.1 >= LEGEND_ROOM.1)
}

/// What the controls floating over a canvas take of it, which fit keeps the graph out of
/// (beyond [`FIT_PAD`]), px: the open legend down the left side or its button at the top,
/// and the zoom controls along the bottom.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Reserve {
    pub left: f32,
    pub top: f32,
    pub bottom: f32,
}

impl Reserve {
    /// The width of the open legend, past the pad.
    const LEGEND_W: f32 = 176.0;
    /// The legend's button over the top left, past the pad.
    const LEGEND_BUTTON_H: f32 = 24.0;
    /// The zoom controls, past the pad.
    const ZOOM_H: f32 = 32.0;

    /// What a canvas of `view` whose legend is `legend` (see [`legend_shown`]) reserves.
    pub fn of(legend: Option<bool>, view: (f32, f32)) -> Reserve {
        let open = legend_shown(legend, view);
        Reserve {
            left: if open { Self::LEGEND_W } else { 0.0 },
            top: if open { 0.0 } else { Self::LEGEND_BUTTON_H },
            bottom: Self::ZOOM_H,
        }
    }
}

/// The frame that shows all of `content` in `view` outside `reserve`, never larger than life.
pub fn fit_frame(content: (f32, f32), view: (f32, f32), reserve: Reserve) -> Frame {
    let room = (
        (view.0 - reserve.left - 2.0 * FIT_PAD) / content.0,
        (view.1 - reserve.top - reserve.bottom - 2.0 * FIT_PAD) / content.1,
    );
    let scale = room.0.min(room.1);
    let scale = if scale.is_finite() && scale > 0.0 {
        scale.min(1.0)
    } else {
        1.0
    };
    // The content's middle goes to the middle of what is left of the view.
    Frame {
        scale,
        focus: (
            content.0 * 0.5 - reserve.left * 0.5 / scale,
            content.1 * 0.5 - (reserve.top - reserve.bottom) * 0.5 / scale,
        ),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Fit,
    Manual(Frame),
}

/// A drag that has begun: the frame it began from.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Drag {
    from: Frame,
    moved: bool,
}

/// A canvas's view: fit until the person zooms or pans, then where they left it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Viewport {
    mode: Mode,
    drag: Option<Drag>,
    /// Whether the legend is open as the person left it, which fit leaves room for.
    pub legend: Option<bool>,
}

impl Default for Viewport {
    fn default() -> Self {
        Viewport {
            mode: Mode::Fit,
            drag: None,
            legend: None,
        }
    }
}

impl Viewport {
    /// The frame to draw: fit's, or the one kept.
    pub fn frame(&self, content: (f32, f32), view: (f32, f32)) -> Frame {
        match self.mode {
            Mode::Fit => fit_frame(content, view, Reserve::of(self.legend, view)),
            Mode::Manual(f) => f,
        }
    }

    #[cfg(test)]
    pub fn is_fit(&self) -> bool {
        self.mode == Mode::Fit
    }

    /// The whole graph in view, and kept so as the view changes.
    pub fn fit(&mut self) {
        self.mode = Mode::Fit;
    }

    /// 100 %, about the middle of the view.
    pub fn reset(&mut self, content: (f32, f32), view: (f32, f32)) {
        let was = self.frame(content, view);
        self.mode = Mode::Manual(Frame { scale: 1.0, ..was });
    }

    fn set(&mut self, frame: Frame) {
        self.mode = Mode::Manual(frame);
    }

    /// `factor` times the scale, the view point `at` staying where it is.
    pub fn zoom_at(&mut self, factor: f32, at: (f32, f32), content: (f32, f32), view: (f32, f32)) {
        let was = self.frame(content, view);
        let scale = (was.scale * factor).clamp(MIN_SCALE.min(was.scale), MAX_SCALE);
        if !scale.is_finite() || (scale - was.scale).abs() < f32::EPSILON {
            return;
        }
        let under = was.to_content(at, view);
        self.set(Frame {
            scale,
            focus: (
                under.0 - (at.0 - view.0 * 0.5) / scale,
                under.1 - (at.1 - view.1 * 0.5) / scale,
            ),
        });
    }

    /// `factor` times the scale about the middle of the view.
    pub fn zoom_by(&mut self, factor: f32, content: (f32, f32), view: (f32, f32)) {
        self.zoom_at(factor, (view.0 * 0.5, view.1 * 0.5), content, view);
    }

    /// The content moved by `(dx, dy)` view px.
    pub fn pan_by(&mut self, dx: f32, dy: f32, content: (f32, f32), view: (f32, f32)) {
        let was = self.frame(content, view);
        self.set(Self::kept(
            Frame {
                scale: was.scale,
                focus: (was.focus.0 - dx / was.scale, was.focus.1 - dy / was.scale),
            },
            content,
        ));
    }

    /// The middle of the view on the content point `p`, at the scale it has.
    pub fn centre_on(&mut self, p: (f32, f32), content: (f32, f32), view: (f32, f32)) {
        let was = self.frame(content, view);
        self.set(Frame {
            scale: was.scale,
            focus: p,
        });
    }

    /// `frame` with its focus kept within a quarter of the content's size beyond its edges, so
    /// a pan cannot lose the graph.
    fn kept(mut frame: Frame, content: (f32, f32)) -> Frame {
        frame.focus.0 = frame.focus.0.clamp(-content.0 * 0.25, content.0 * 1.25);
        frame.focus.1 = frame.focus.1.clamp(-content.1 * 0.25, content.1 * 1.25);
        frame
    }

    /// A drag of the canvas pans it. The point it ends on, when it moved no further than a
    /// click does, is that click (a press on a node drawn as a mark in the overview).
    pub fn drag(&mut self, ev: DragEvent, content: (f32, f32), view: (f32, f32)) -> Option<Point> {
        match ev.phase {
            DragPhase::Start => {
                self.drag = Some(Drag {
                    from: self.frame(content, view),
                    moved: false,
                });
                None
            }
            DragPhase::Move => {
                if let Some(d) = self.drag.as_mut() {
                    if ev.dx.abs() >= CLICK_SLOP || ev.dy.abs() >= CLICK_SLOP {
                        d.moved = true;
                    }
                    if d.moved {
                        let from = d.from;
                        self.set(Self::kept(
                            Frame {
                                scale: from.scale,
                                focus: (
                                    from.focus.0 - ev.dx / from.scale,
                                    from.focus.1 - ev.dy / from.scale,
                                ),
                            },
                            content,
                        ));
                    }
                }
                None
            }
            DragPhase::End => {
                let d = self.drag.take()?;
                (!d.moved).then_some(ev.at)
            }
        }
    }

    /// The wheel or two fingers on a trackpad: Cmd (or Ctrl) zooms about the pointer, the rest
    /// pans.
    pub fn wheel(&mut self, ev: &WheelEvent, content: (f32, f32)) {
        let view = (ev.size.w, ev.size.h);
        if ev.mods.cmd || ev.mods.ctrl {
            let factor = (1.0 - ev.dy * 0.005).clamp(0.8, 1.25);
            self.zoom_at(factor, (ev.at.x, ev.at.y), content, view);
        } else {
            self.pan_by(-ev.dx, -ev.dy, content, view);
        }
    }
}

#[cfg(test)]
mod tests {
    use weft::Size;

    use super::*;

    const CONTENT: (f32, f32) = (1200.0, 700.0);
    const VIEW: (f32, f32) = (640.0, 480.0);

    #[test]
    fn fit_puts_the_whole_content_in_view_with_room_round_it() {
        for (content, view) in [
            (CONTENT, VIEW),
            ((5000.0, 90_000.0), (900.0, 500.0)),
            ((300.0, 200.0), (1200.0, 800.0)),
            ((24_000.0, 300.0), (400.0, 700.0)),
        ] {
            let f = fit_frame(content, view, Reserve::default());
            let (x0, y0) = f.to_view((0.0, 0.0), view);
            let (x1, y1) = f.to_view(content, view);
            assert!(
                x0 >= FIT_PAD - 0.01 && y0 >= FIT_PAD - 0.01,
                "{content:?} in {view:?}"
            );
            assert!(
                x1 <= view.0 - FIT_PAD + 0.01 && y1 <= view.1 - FIT_PAD + 0.01,
                "{content:?} in {view:?}"
            );
            assert!(f.scale <= 1.0);
        }
    }

    #[test]
    fn zoom_about_a_point_keeps_the_content_under_it_still() {
        let mut v = Viewport::default();
        v.pan_by(37.0, -12.0, CONTENT, VIEW);
        let at = (500.0, 90.0);
        for factor in [1.25, 1.25, 0.8, 0.5, 3.0] {
            let before = v.frame(CONTENT, VIEW);
            let under = before.to_content(at, VIEW);
            v.zoom_at(factor, at, CONTENT, VIEW);
            let after = v.frame(CONTENT, VIEW);
            assert_ne!(before.scale, after.scale);
            let (x, y) = after.to_view(under, VIEW);
            assert!(
                (x - at.0).abs() < 0.01 && (y - at.1).abs() < 0.01,
                "{factor}: {x} {y}"
            );
        }
    }

    #[test]
    fn zoom_stops_at_the_limits_and_moves_nothing_there() {
        let mut v = Viewport::default();
        for _ in 0..60 {
            v.zoom_by(STEP, CONTENT, VIEW);
        }
        let top = v.frame(CONTENT, VIEW);
        assert_eq!(top.scale, MAX_SCALE);
        v.zoom_at(STEP, (10.0, 10.0), CONTENT, VIEW);
        assert_eq!(v.frame(CONTENT, VIEW), top);
        for _ in 0..80 {
            v.zoom_by(1.0 / STEP, CONTENT, VIEW);
        }
        assert_eq!(v.frame(CONTENT, VIEW).scale, MIN_SCALE);
    }

    #[test]
    fn fit_follows_the_view_until_the_person_moves_it() {
        let mut v = Viewport::default();
        let small = v.frame(CONTENT, VIEW).scale;
        let big = v.frame(CONTENT, (1600.0, 1000.0)).scale;
        assert!(big > small, "fit is worked out for the view it is drawn in");
        v.zoom_by(STEP, CONTENT, VIEW);
        assert!(!v.is_fit());
        assert_eq!(v.frame(CONTENT, (1600.0, 1000.0)), v.frame(CONTENT, VIEW));
        v.fit();
        assert!(v.is_fit());
    }

    #[test]
    fn a_drag_pans_and_a_still_press_is_a_click() {
        let mut v = Viewport::default();
        let ev = |phase, dx, dy| DragEvent {
            phase,
            dx,
            dy,
            at: Point::new(40.0 + dx, 50.0 + dy),
            size: Size::new(VIEW.0, VIEW.1),
            rtl: false,
        };
        let start = v.frame(CONTENT, VIEW);
        assert_eq!(v.drag(ev(DragPhase::Start, 0.0, 0.0), CONTENT, VIEW), None);
        assert_eq!(v.drag(ev(DragPhase::Move, 1.0, 1.0), CONTENT, VIEW), None);
        assert_eq!(
            v.drag(ev(DragPhase::End, 1.0, 1.0), CONTENT, VIEW),
            Some(Point::new(41.0, 51.0))
        );
        assert!(v.is_fit(), "a click leaves fit alone");

        v.drag(ev(DragPhase::Start, 0.0, 0.0), CONTENT, VIEW);
        v.drag(ev(DragPhase::Move, 30.0, -20.0), CONTENT, VIEW);
        assert_eq!(v.drag(ev(DragPhase::End, 30.0, -20.0), CONTENT, VIEW), None);
        let end = v.frame(CONTENT, VIEW);
        assert!((end.focus.0 - (start.focus.0 - 30.0 / start.scale)).abs() < 0.01);
        assert!((end.focus.1 - (start.focus.1 + 20.0 / start.scale)).abs() < 0.01);
    }

    #[test]
    fn the_wheel_zooms_with_cmd_and_pans_without() {
        let mut v = Viewport::default();
        let mut ev = WheelEvent {
            dx: 0.0,
            dy: -20.0,
            mods: weft::Mods::default(),
            at: Point::new(100.0, 100.0),
            size: Size::new(VIEW.0, VIEW.1),
        };
        v.wheel(&ev, CONTENT);
        let panned = v.frame(CONTENT, VIEW);
        assert_eq!(
            panned.scale,
            fit_frame(CONTENT, VIEW, Reserve::default()).scale
        );
        ev.mods.cmd = true;
        v.wheel(&ev, CONTENT);
        assert!(v.frame(CONTENT, VIEW).scale > panned.scale);
    }
}
