//! The two-tone pictures of the empty states, ported from Weft 9caf6fda (`kit/src/illustration`);
//! the kit's own `Illustration` replaces this module when the pin moves.

use std::sync::{Arc, LazyLock};

use weft::{Cap, Color, ColorExt, Cx, El, Join, Path, Point, Rect, el};

/// What an empty state's picture shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Art {
    /// Nothing made or received yet: an open, empty box.
    NothingHere,
    /// A search or a filter with no match: a glass over a page.
    NoResults,
    /// Something to go looking for: a glass over a map.
    Search,
}

/// How a shape is painted: the theme's accent in a few strengths over its surfaces.
#[derive(Clone, Copy)]
enum Ink {
    /// The large shape behind it all.
    Wash,
    /// A pale fill.
    Soft,
    /// A pale fill with an outline.
    Tint,
    /// The accent.
    Solid,
    /// A surface with an outline: the main object.
    Paper,
    /// A line of the accent.
    Line,
    /// A pale line.
    Faint,
    /// A pale dashed line.
    Dash,
}

type Shape = (&'static str, Ink);
/// A shape with its path read.
type Read = (Arc<Path>, Ink);

/// The grid the shapes are drawn on, and the width of an outline on it.
const WIDE: f32 = 160.0;
const HIGH: f32 = 120.0;
const LINE: f32 = 2.0;

/// The pale shape behind a scene and the line it stands on.
const BACK: Shape = ("E80 58 62 48", Ink::Wash);
const GROUND: Shape = ("M30 104H130", Ink::Faint);

const NOTHING_HERE: &[Shape] = &[
    BACK,
    GROUND,
    ("M50 60L62 46H98L110 60Z", Ink::Soft),
    (
        "M50 60H110V100Q110 104 106 104H54Q50 104 50 100Z",
        Ink::Paper,
    ),
    ("M50 60L38 48L68 44L80 56Z", Ink::Tint),
    ("M110 60L122 48L92 44L80 56Z", Ink::Tint),
    ("M70 82H90", Ink::Line),
    ("M72 34C76 26 86 36 92 22", Ink::Dash),
    ("O95 18 3", Ink::Solid),
];

const NO_RESULTS: &[Shape] = &[
    BACK,
    GROUND,
    ("R44 22 56 76 7", Ink::Paper),
    ("M55 38H88M55 50H80M55 62H70", Ink::Faint),
    ("O95 68 21", Ink::Tint),
    ("M110 84L124 98", Ink::Line),
    ("M88 61L102 75M102 61L88 75", Ink::Line),
    ("M32 40v8M28 44h8", Ink::Line),
    ("O126 36 3", Ink::Soft),
];

const SEARCH: &[Shape] = &[
    BACK,
    GROUND,
    (
        "M26 38L58 28L94 40L130 28V88L94 100L58 88L26 98Z",
        Ink::Paper,
    ),
    ("M58 28V88M94 40V100", Ink::Faint),
    ("M38 82C46 62 66 80 76 64C86 48 102 62 116 46", Ink::Dash),
    ("O76 56 19", Ink::Tint),
    ("M90 70L106 86", Ink::Line),
    (
        "M118 34C110 34 110 46 118 54C126 46 126 34 118 34Z",
        Ink::Solid,
    ),
];

impl Art {
    fn shapes(self) -> &'static [Read] {
        static ALL: LazyLock<[Vec<Read>; 3]> = LazyLock::new(|| {
            [NOTHING_HERE, NO_RESULTS, SEARCH].map(|scene| {
                scene
                    .iter()
                    .map(|&(d, ink)| (Arc::new(read(d).0), ink))
                    .collect()
            })
        });
        &ALL[self as usize]
    }
}

/// The picture of `art`, `width` px wide and three quarters as high. It is decoration: the words
/// beside it say what is missing.
pub(super) fn illustration<S: 'static>(cx: &Cx, key: &str, art: Art, width: f32) -> El<S> {
    let t = cx.theme();
    let dark = t.scheme.is_dark();
    let accent = t.colors.accent;
    let paper = if dark {
        t.colors.raised.mix(accent, 0.04)
    } else {
        t.colors.raised
    };
    let tone = |share: f32| paper.mix(accent, share);
    let wash = accent.with_alpha(if dark { 0.09 } else { 0.06 });
    let height = width * HIGH / WIDE;
    let mut out = el()
        .key(key)
        .size(width, height)
        .shrink(0.0)
        .a11y_hidden(true);
    for (shape, ink) in art.shapes() {
        let mut e = weft::path(Arc::clone(shape))
            .view_box(Rect::new(0.0, 0.0, WIDE, HIGH))
            .size(width, height)
            .absolute()
            .left(0.0)
            .top(0.0)
            .a11y_hidden(true);
        let (fill, stroke): (Option<Color>, Option<Color>) = match ink {
            Ink::Wash => (Some(wash), None),
            Ink::Soft => (Some(tone(0.16)), None),
            Ink::Tint => (Some(tone(0.09)), Some(tone(0.62))),
            Ink::Solid => (Some(accent), None),
            Ink::Paper => (Some(paper), Some(tone(0.62))),
            Ink::Line => (None, Some(tone(0.62))),
            Ink::Faint => (None, Some(tone(0.24))),
            Ink::Dash => (None, Some(tone(0.4))),
        };
        if let Some(c) = fill {
            e = e.path_fill(c);
        }
        if let Some(c) = stroke {
            e = e
                .path_stroke(c, LINE)
                .stroke_cap(Cap::Round)
                .stroke_join(Join::Round);
        }
        if matches!(ink, Ink::Dash) {
            e = e.stroke_dash([3.0, 6.0]);
        }
        out = out.child(e);
    }
    out
}

/// The path `d` spells, and whether all of it was read; what cannot be read ends it. `M L H V C
/// Q Z`, capitals in grid units and small letters from where the pen is, and three whole shapes:
/// `O x y r` a circle, `E x y rx ry` an ellipse, `R x y w h r` a box with round corners.
fn read(d: &str) -> (Path, bool) {
    let mut path = Path::new();
    let mut at = Point::new(0.0, 0.0);
    let mut start = at;
    let mut command = b' ';
    let bytes = d.as_bytes();
    let mut i = 0;
    let number = |i: &mut usize| -> Option<f32> {
        while *i < bytes.len() && (bytes[*i] == b' ' || bytes[*i] == b',') {
            *i += 1;
        }
        let from = *i;
        if *i < bytes.len() && bytes[*i] == b'-' {
            *i += 1;
        }
        let mut dot = false;
        while *i < bytes.len() && (bytes[*i].is_ascii_digit() || (bytes[*i] == b'.' && !dot)) {
            dot |= bytes[*i] == b'.';
            *i += 1;
        }
        d[from..*i].parse().ok()
    };
    while i < bytes.len() {
        let c = bytes[i];
        if c == b' ' || c == b',' {
            i += 1;
            continue;
        }
        if c.is_ascii_alphabetic() {
            command = c;
            i += 1;
            if command.eq_ignore_ascii_case(&b'z') {
                path.close();
                at = start;
                continue;
            }
        }
        let base = if command.is_ascii_lowercase() {
            at
        } else {
            Point::new(0.0, 0.0)
        };
        macro_rules! next {
            () => {
                match number(&mut i) {
                    Some(n) => n,
                    None => return (path, false),
                }
            };
        }
        macro_rules! point {
            () => {{
                let x = next!();
                let y = next!();
                Point::new(base.x + x, base.y + y)
            }};
        }
        match command.to_ascii_uppercase() {
            b'M' => {
                at = point!();
                start = at;
                path.move_to(at);
                // Numbers that follow are lines.
                command = if command == b'm' { b'l' } else { b'L' };
            }
            b'L' => {
                at = point!();
                path.line_to(at);
            }
            b'H' => {
                at.x = base.x + next!();
                path.line_to(at);
            }
            b'V' => {
                at.y = base.y + next!();
                path.line_to(at);
            }
            b'Q' => {
                let a = point!();
                at = point!();
                path.quad_to(a, at);
            }
            b'C' => {
                let a = point!();
                let b = point!();
                at = point!();
                path.cubic_to(a, b, at);
            }
            b'O' => {
                let c = point!();
                let r = next!();
                at = ellipse(&mut path, c, r, r);
                start = at;
            }
            b'E' => {
                let c = point!();
                let (rx, ry) = (next!(), next!());
                at = ellipse(&mut path, c, rx, ry);
                start = at;
            }
            b'R' => {
                let o = point!();
                let (w, h, r) = (next!(), next!(), next!());
                let r = r.min(w / 2.0).min(h / 2.0);
                at = Point::new(o.x + r, o.y);
                start = at;
                path.move_to(at);
                for (line, corner) in [
                    ((o.x + w - r, o.y), (o.x + w, o.y + r)),
                    ((o.x + w, o.y + h - r), (o.x + w - r, o.y + h)),
                    ((o.x + r, o.y + h), (o.x, o.y + h - r)),
                    ((o.x, o.y + r), (o.x + r, o.y)),
                ] {
                    path.line_to(Point::new(line.0, line.1));
                    path.arc_to(r, r, 0.0, false, true, Point::new(corner.0, corner.1));
                }
                path.close();
            }
            _ => return (path, false),
        }
    }
    (path, true)
}

/// A closed ellipse drawn clockwise from its right end; where the pen is left.
fn ellipse(path: &mut Path, c: Point, rx: f32, ry: f32) -> Point {
    let from = Point::new(c.x + rx, c.y);
    path.move_to(from);
    path.arc_to(rx, ry, 0.0, false, true, Point::new(c.x - rx, c.y));
    path.arc_to(rx, ry, 0.0, false, true, from);
    path.close();
    from
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shape_is_read_to_its_end_and_stays_on_the_grid() {
        for &(d, _) in NOTHING_HERE.iter().chain(NO_RESULTS).chain(SEARCH) {
            let (path, whole) = read(d);
            assert!(whole && !path.is_empty(), "{d}");
            let b = path.bounds();
            assert!(
                b.x >= 0.0 && b.y >= 0.0 && b.right() <= WIDE && b.bottom() <= HIGH,
                "{d}: {b:?}"
            );
        }
    }
}
