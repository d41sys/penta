//! Penta's look on Weft: the Penta themes with the accent, density and text size the Settings
//! pane picks, put on the design system's scale (`ui::tokens`), and the data colours for
//! HTTP methods, statuses, row highlights, and syntax tokens.

use weft::{Color, ColorExt, CornerStyle, Density, Scheme, Theme};

use crate::tokens::{self, Parts};

/// The accent presets of React's Appearance settings (`--swatch-*`, `[data-accent=*]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Accent {
    Cyan,
    Cobalt,
    Emerald,
    Amber,
    Rose,
    Mono,
}

impl Accent {
    pub const ALL: [Accent; 6] = [
        Accent::Cyan,
        Accent::Cobalt,
        Accent::Emerald,
        Accent::Amber,
        Accent::Rose,
        Accent::Mono,
    ];

    /// Stable id: the saved value and the swatch keys (`settings-accent-<id>`).
    pub fn id(self) -> &'static str {
        match self {
            Accent::Cyan => "cyan",
            Accent::Cobalt => "cobalt",
            Accent::Emerald => "emerald",
            Accent::Amber => "amber",
            Accent::Rose => "rose",
            Accent::Mono => "mono",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Accent::Cyan => "Cyan",
            Accent::Cobalt => "Cobalt",
            Accent::Emerald => "Emerald",
            Accent::Amber => "Amber",
            Accent::Rose => "Rose",
            Accent::Mono => "Mono",
        }
    }

    pub fn from_id(id: &str) -> Option<Accent> {
        Accent::ALL.into_iter().find(|a| a.id() == id)
    }

    /// `--accent` under the dark and the light theme.
    fn hex(self, scheme: Scheme) -> u32 {
        match (self, scheme) {
            (Accent::Cyan, Scheme::Dark) => 0x1BA6E0,
            (Accent::Cyan, Scheme::Light) => 0x0284C7,
            (Accent::Cobalt, Scheme::Dark) => 0x4F8DF7,
            (Accent::Cobalt, Scheme::Light) => 0x2563EB,
            (Accent::Emerald, Scheme::Dark) => 0x34C174,
            (Accent::Emerald, Scheme::Light) => 0x15803D,
            (Accent::Amber, Scheme::Dark) => 0xE8A33D,
            (Accent::Amber, Scheme::Light) => 0xB45309,
            (Accent::Rose, Scheme::Dark) => 0xF06285,
            (Accent::Rose, Scheme::Light) => 0xBE123C,
            (Accent::Mono, Scheme::Dark) => 0xB4BCC9,
            (Accent::Mono, Scheme::Light) => 0x3F4654,
        }
    }

    /// The swatch colour (`--swatch-*`), the same under both themes.
    pub fn swatch(self) -> Color {
        Color::hex(match self {
            Accent::Mono => 0x9BA3B1,
            other => other.hex(Scheme::Dark),
        })
    }
}

/// The interface font size React draws its chrome for (`uiFontSize` null).
pub const BASE_FONT_SIZE: f32 = 13.0;
/// The bounds of React's UI font size setting (`TERM_LIMITS.uiFontSize`).
pub const FONT_SIZE_RANGE: (f32, f32) = (9.0, 24.0);

/// What the Appearance settings change in the theme.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Look {
    pub accent: Accent,
    pub density: Density,
    pub corners: CornerStyle,
    /// The interface font size in px; [`BASE_FONT_SIZE`] draws as designed.
    pub font_size: f32,
    /// How parts are told apart: lines between them, or a surface each.
    pub parts: Parts,
}

impl Default for Look {
    /// Penta's look: amber accent, default density, square corners, 13 px.
    fn default() -> Look {
        Look {
            accent: Accent::Amber,
            density: Density::Default,
            corners: CornerStyle::Sharp,
            font_size: BASE_FONT_SIZE,
            parts: Parts::Lines,
        }
    }
}

/// The Penta theme of `scheme` with `look` applied: accent (and its focus ring at React's
/// `--border-focus` strength), density, text size, and React's semantic colours.
pub fn penta(scheme: Scheme, look: Look) -> Theme {
    let base = match scheme {
        Scheme::Dark => Theme::penta_dark(),
        Scheme::Light => Theme::penta_light(),
    };
    let mut theme = base
        .with_accent(Color::hex(look.accent.hex(scheme)))
        .with_corners(look.corners)
        .with_text_scale(look.font_size / BASE_FONT_SIZE);
    let sem = Sem::of(scheme);
    let c = &mut theme.colors;
    // One cool temperature in the light theme: the kit's warm paper against Penta's grey
    // surfaces read as two themes.
    if scheme == Scheme::Light {
        c.page = Color::hex(0xF4F6F9);
        c.raised = Color::hex(0xFFFFFF);
        c.overlay = Color::hex(0xFFFFFF);
        c.line = Color::hex(0xDFE3EA);
        c.line_strong = Color::hex(0xC9CFD9);
    }
    // A secondary button is a fill of this: it has to show on the island, a dialog and a part.
    c.sunken = Color::hex(match scheme {
        Scheme::Dark => 0x262B38,
        Scheme::Light => 0xE6E9EF,
    });
    c.success = sem.ok;
    c.warning = sem.warn;
    c.danger = sem.err;
    c.misspelled = sem.err;
    c.focus_ring = c.accent.with_alpha(match scheme {
        Scheme::Dark => 0.58,
        Scheme::Light => 0.55,
    });
    // The radii of the system (island, control, tag): square, a little round, round. Each
    // level differs between every two styles, so a change of style shows on every surface.
    // The kit rounds a control by the small radius plus its 4 px inset, so a tag's radius
    // (small) and a control's (medium) keep that step.
    let (large, medium, small) = corner_radii(look.corners);
    theme.radii.large = large;
    theme.radii.medium = medium;
    theme.radii.small = small;
    // The type scale and its two weights, at the UI font size; the kit's text lands on it.
    let [xs, sm, md, lg, xl] = tokens::type_steps(look.font_size);
    let ty = &mut theme.text;
    (ty.xs, ty.sm, ty.md, ty.lg, ty.xl) = (xs, sm, md, lg, xl);
    ty.menu = sm.size;
    ty.select = sm.size;
    ty.tooltip = xs.size + (sm.size - xs.size) / 2.0;
    ty.weight.medium = tokens::REGULAR;
    ty.weight.semibold = tokens::SEMIBOLD;
    ty.weight.bold = tokens::SEMIBOLD;
    theme.spacing = tokens::spacing(look.density);
    if scheme == Scheme::Light {
        theme.code.surface = Color::hex(0xF4F6F9);
        theme.code.strip = Color::hex(0xE9ECF1);
    }
    look.parts.mark(&mut theme);
    theme
}

/// The (island, control, tag) radii of a corner style.
fn corner_radii(corners: CornerStyle) -> (f32, f32, f32) {
    match corners {
        CornerStyle::Sharp => (0.0, 0.0, 0.0),
        CornerStyle::Soft => (8.0, 6.0, 2.0),
        CornerStyle::Round => (12.0, 8.0, 4.0),
    }
}

/// The (light, dark) pair for `Runtime::set_themes` / `Act::set_themes`.
pub fn penta_pair(look: Look) -> (Theme, Theme) {
    (penta(Scheme::Light, look), penta(Scheme::Dark, look))
}

/// React's `--sem-*` and the two syntax hues highlights borrow, converted from OKLCH.
struct Sem {
    ok: Color,
    warn: Color,
    high: Color,
    err: Color,
    info: Color,
    key: Color,
    kw: Color,
}

impl Sem {
    fn of(scheme: Scheme) -> Sem {
        let h = Color::hex;
        match scheme {
            Scheme::Dark => Sem {
                ok: h(0x65C67D),
                warn: h(0xE6AC3D),
                high: h(0xF98E52),
                err: h(0xF97770),
                info: h(0x63B9FE),
                key: h(0x57C5C5),
                kw: h(0xC0A1E4),
            },
            Scheme::Light => Sem {
                ok: h(0x006D23),
                warn: h(0x925200),
                high: h(0xAF4100),
                err: h(0xAC262A),
                info: h(0x005FA3),
                key: h(0x00637A),
                kw: h(0x623E96),
            },
        }
    }
}

/// The colour of an HTTP method (`methodClass`): GET green, POST orange, PUT/PATCH amber,
/// DELETE red, anything else the body text colour. React draws these semibold.
pub fn method_color(t: &Theme, method: &str) -> Color {
    let sem = Sem::of(t.scheme);
    if method.eq_ignore_ascii_case("GET") {
        sem.ok
    } else if method.eq_ignore_ascii_case("POST") {
        sem.high
    } else if method.eq_ignore_ascii_case("PUT") || method.eq_ignore_ascii_case("PATCH") {
        sem.warn
    } else if method.eq_ignore_ascii_case("DELETE") {
        sem.err
    } else {
        t.colors.text_body
    }
}

/// The colour of a status code (`statusClass`): 2xx green, 3xx blue, 4xx amber, 5xx red;
/// no response or 1xx is muted. A redirect is never the accent: the default one is amber too,
/// and it would read as a refusal.
pub fn status_color(t: &Theme, status: Option<u16>) -> Color {
    let sem = Sem::of(t.scheme);
    match status {
        Some(500..) => sem.err,
        Some(400..=499) => sem.warn,
        Some(300..=399) => sem.info,
        Some(200..=299) => sem.ok,
        _ => t.colors.text_faint,
    }
}

/// Row highlight names in menu order.
pub const HIGHLIGHTS: [&str; 8] = [
    "red", "orange", "yellow", "green", "cyan", "blue", "magenta", "gray",
];

/// The colour of a highlight name (`[data-highlight=*]`); unknown names are `None`. A row is
/// tinted with it at 14 % (42 % selected, 20 % hovered): see [`highlight_tint`].
pub fn highlight_color(t: &Theme, name: &str) -> Option<Color> {
    let sem = Sem::of(t.scheme);
    Some(match name {
        "red" => sem.err,
        "orange" => sem.high,
        "yellow" => sem.warn,
        "green" => sem.ok,
        "cyan" => sem.key,
        "blue" => sem.info,
        "magenta" => sem.kw,
        "gray" => t.colors.text_faint,
        _ => return None,
    })
}

/// The token kinds of React's Pretty view (`--syn-*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Syntax {
    Key,
    Val,
    Str,
    Num,
    Kw,
    Cmd,
    Flag,
    Url,
    Punct,
    Comment,
}

/// `--syn-*` of the theme's scheme, converted from OKLCH.
pub fn syntax_color(t: &Theme, s: Syntax) -> Color {
    let dark = t.scheme == Scheme::Dark;
    Color::hex(match (s, dark) {
        (Syntax::Key, true) => 0x57C5C5,
        (Syntax::Key, false) => 0x00637A,
        (Syntax::Val, true) => 0xD8DCE4,
        (Syntax::Val, false) => 0x1C2433,
        (Syntax::Str, true) => 0x88C28A,
        (Syntax::Str, false) => 0x00661E,
        (Syntax::Num, true) => 0xE0A26F,
        (Syntax::Num, false) => 0x964100,
        (Syntax::Kw, true) => 0xC0A1E4,
        (Syntax::Kw, false) => 0x623E96,
        (Syntax::Cmd, true) => 0x85B4F0,
        (Syntax::Cmd, false) => 0x00569F,
        (Syntax::Flag, true) => 0xE89B80,
        (Syntax::Flag, false) => 0x9C3917,
        (Syntax::Url, true) => 0x63BFE1,
        (Syntax::Url, false) => 0x00628F,
        (Syntax::Punct | Syntax::Comment, true) => 0x767F8E,
        (Syntax::Punct | Syntax::Comment, false) => 0x626E82,
    })
}

/// A highlighted row's fill: the highlight at 14 %, or 42 % when the row is selected, so that
/// the chosen one stands out among neighbours of the same colour.
pub fn highlight_tint(color: Color, selected: bool) -> Color {
    color.with_alpha(if selected { 0.42 } else { 0.14 })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_redirect_reads_as_neither_a_refusal_nor_the_accent() {
        let (light, dark) = penta_pair(Look::default());
        for t in [light, dark] {
            let redirect = status_color(&t, Some(302));
            assert_ne!(redirect, status_color(&t, Some(403)));
            assert_ne!(redirect, t.colors.accent);
        }
    }
}
