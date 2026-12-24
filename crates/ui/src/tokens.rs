//! Every metric and surface colour of the interface. Pane code reads these and never writes a
//! raw size, gap, radius or colour of its own.
//!
//! The Appearance settings reach here through the theme: [`spacing`] is what `theme::penta`
//! gives the theme for a density, and [`Tokens::of`] reads the density and the text scale back
//! from it, so a component needs nothing but the theme.

use serde::{Deserialize, Serialize};
use weft::{Color, ColorExt, Density, Scheme, Spacing, TextSize, Theme};

/// The spacing scale. Nothing is placed off it.
pub mod space {
    pub const XXS: f32 = 2.0;
    pub const XS: f32 = 4.0;
    pub const SM: f32 = 8.0;
    pub const MD: f32 = 12.0;
    pub const LG: f32 = 16.0;
    pub const XL: f32 = 24.0;
    pub const XXL: f32 = 40.0;
}

/// The weights: running text, the chosen tab, titles.
pub const REGULAR: u16 = 400;
pub const MEDIUM: u16 = 500;
pub const SEMIBOLD: u16 = 600;

/// The type scale at the 13 px body: (size, line height) of each role.
const CAPTION: (f32, f32) = (11.0, 14.0);
const LABEL: (f32, f32) = (12.0, 16.0);
const BODY: (f32, f32) = (13.0, 18.0);
const TITLE: (f32, f32) = (15.0, 20.0);
const HEADING: (f32, f32) = (17.0, 24.0);
const DISPLAY: (f32, f32) = (22.0, 28.0);
/// The body size the scale is drawn for; the UI font size setting scales from it.
pub const BODY_SIZE: f32 = BODY.0;

/// One step of the type scale.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Step {
    pub size: f32,
    pub line: f32,
}

/// The type scale, scaled by the UI font size.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Type {
    pub caption: Step,
    pub label: Step,
    pub body: Step,
    pub title: Step,
    pub heading: Step,
    pub display: Step,
}

/// Corner radii, one per level, concentric.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Radius {
    pub island: f32,
    pub control: f32,
    pub tag: f32,
    /// Every popup (menu, select list, panel): the kit's row radius plus its 4 px inset, so a
    /// popup's corner is concentric with what it holds.
    pub popup: f32,
}

/// How a window's parts (see [`super::part`]) are told apart: the Appearance › Parts setting.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Parts {
    /// One canvas: a line between adjacent parts, a tinted title strip on each, and the
    /// content of a part on a grey well with a small radius and a 1 px line.
    #[default]
    Lines,
    /// Each part a filled, radiused surface with a gap round it and no line.
    Surfaces,
}

impl Parts {
    pub const ALL: [Parts; 2] = [Parts::Lines, Parts::Surfaces];

    pub fn label(self) -> &'static str {
        match self {
            Parts::Lines => "Lines",
            Parts::Surfaces => "Surfaces",
        }
    }

    /// The look a theme was made for ([`Parts::mark`]).
    pub fn of(t: &Theme) -> Parts {
        if t.radii.pill > PILL {
            Parts::Surfaces
        } else {
            Parts::Lines
        }
    }

    /// Puts the look on `theme`, which carries it to every component through `cx.theme()`.
    /// Nothing draws with the pill radius that the pill's last pixel could show, so the radius
    /// is where the look rides: [`PILL`] for Lines, one more for Surfaces.
    pub fn mark(self, theme: &mut Theme) {
        theme.radii.pill = match self {
            Parts::Lines => PILL,
            Parts::Surfaces => PILL + 1.0,
        };
    }
}

/// A pill's radius: large enough that any box ends in a half circle.
const PILL: f32 = 999.0;

/// The metrics a pane lays out with, for the theme's density and text scale.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tokens {
    /// How parts are told apart (Appearance › Parts).
    pub parts: Parts,
    /// From an island's inside edge to every row's first thing, left and right.
    pub inset: f32,
    /// Between the controls of a row, and between the rows of a toolbar block.
    pub gap: f32,
    /// Between blocks.
    pub block: f32,
    /// Every button, field, select, segmented control and chip in a pane body.
    pub control_h: f32,
    /// Controls in the window's top bar and an island's header.
    pub chrome_h: f32,
    /// The top bar and an island's header.
    pub bar_h: f32,
    pub tag_h: f32,
    /// A row of a grid or a list.
    pub row_h: f32,
    /// An icon in a control.
    pub icon: f32,
    pub radius: Radius,
    pub text: Type,
}

/// The theme's spacing for a density: Default is the scale, Compact one step down, Comfortable
/// one step up where the room is (gaps and blocks).
pub fn spacing(density: Density) -> Spacing {
    let s = |s1, s2, s3, s4, s5, s6| Spacing {
        s1,
        s2,
        s3,
        s4,
        s5,
        s6,
        s7: space::XXL,
        s8: space::XXL,
    };
    use space::*;
    match density {
        Density::Compact => s(XXS, XS, SM, MD, LG, XL),
        Density::Default => s(XS, SM, MD, LG, XL, XXL),
        Density::Comfortable => s(XS, MD, LG, LG, XL, XXL),
    }
}

/// The theme's text sizes for a UI font size of `px`: the scale's roles on Weft's steps.
pub fn type_steps(px: f32) -> [TextSize; 5] {
    let k = px / BODY_SIZE;
    let step = |(size, line): (f32, f32)| TextSize {
        size: size * k,
        line: line * k,
    };
    [
        step(CAPTION),
        step(BODY),
        step(TITLE),
        step(HEADING),
        step(DISPLAY),
    ]
}

thread_local! {
    /// The look of the theme the view last read tokens from: a split's layout, asked for before
    /// the split is built and given no theme, sizes its gutter by it.
    static LOOK: std::cell::Cell<Parts> = const { std::cell::Cell::new(Parts::Lines) };
}

impl Tokens {
    /// The look of the theme the view is built with (see [`Tokens::of`]).
    pub(super) fn look() -> Parts {
        LOOK.with(std::cell::Cell::get)
    }

    pub fn of(t: &Theme) -> Tokens {
        let parts = Parts::of(t);
        LOOK.with(|l| l.set(parts));
        let k = t.text.sm.size / BODY_SIZE;
        let step = |(size, line): (f32, f32)| Step {
            size: size * k,
            line: line * k,
        };
        let gap = t.spacing.s2;
        // 28, 32 or 36: four steps of the gap above the gap.
        let control_h = 24.0 + gap;
        // The top bar's and an island header's controls keep their margins round a label line
        // that a UI font size above 13 px makes taller than the scale's 16.
        let chrome_grow = (step(LABEL).line - LABEL.1).max(0.0).ceil();
        Tokens {
            parts,
            inset: t.spacing.s4,
            gap,
            block: t.spacing.s3,
            control_h,
            chrome_h: 28.0 + chrome_grow,
            bar_h: 40.0 + chrome_grow,
            tag_h: 20.0,
            row_h: control_h,
            icon: 16.0,
            radius: Radius {
                island: t.radii.large,
                control: t.radii.medium,
                tag: t.radii.small,
                popup: popup_radius(t),
            },
            text: Type {
                caption: step(CAPTION),
                label: step(LABEL),
                body: step(BODY),
                title: step(TITLE),
                heading: step(HEADING),
                display: step(DISPLAY),
            },
        }
    }
}

/// Outer radius = gap + inner radius (the kit's [`Inset`]); square when the look is.
fn popup_radius(t: &Theme) -> f32 {
    if t.radii.small > 0.0 {
        t.radii.small + weft::kit::foundations::Inset::GAP
    } else {
        0.0
    }
}

/// The surface ladder and the few colours that are not data colours.
pub mod color {
    use super::*;

    /// An island's surface.
    pub fn island(t: &Theme) -> Color {
        match t.scheme {
            Scheme::Dark => Color::hex(0x151820),
            Scheme::Light => Color::hex(0xFFFFFF),
        }
    }

    /// The fill of a grouped form ([`crate::form::group`]): a white card on the light
    /// theme's surface, else a step off the canvas.
    pub fn group(t: &Theme) -> Color {
        match (Parts::of(t), t.scheme) {
            (Parts::Surfaces, Scheme::Light) => Color::hex(0xFFFFFF),
            _ => head(t),
        }
    }

    /// The list column of [`crate::master_detail`]: clearly darker than the page, a grey step
    /// in the light theme.
    pub fn rail(t: &Theme) -> Color {
        match t.scheme {
            Scheme::Dark => Color::hex(0x0B0D12),
            Scheme::Light => Color::hex(0xE4E8EE),
        }
    }

    /// The bar of actions under a form ([`crate::action_bar`]): [`head`], with the light
    /// theme's grey in [`rail`]'s hue.
    pub fn action_bar(t: &Theme) -> Color {
        match t.scheme {
            Scheme::Dark => head(t),
            Scheme::Light => Color::hex(0xECEFF4),
        }
    }

    /// A bar of actions under a form, and a grouped form: a step off the island.
    pub fn bar(t: &Theme) -> Color {
        surface(t)
    }

    /// The focused island's edge: the accent, 1 px.
    pub fn island_focus(t: &Theme) -> Color {
        t.colors.focus_ring
    }

    /// The line between regions, rows and headers.
    pub fn hairline(t: &Theme) -> Color {
        match t.scheme {
            Scheme::Dark => Color::new(1.0, 1.0, 1.0, 0.075),
            Scheme::Light => Color::new(0.059, 0.09, 0.165, 0.09),
        }
    }

    /// What a well (an editor, code, a field) is filled with: a solid step back from what it
    /// sits in, so a well under a title strip reads as sunk and never as a second strip, and a
    /// well inside a well is the same colour, not a lighter one. In the dark a well is the black under
    /// the grey bars: a touch below the island, never above it.
    pub fn well(t: &Theme) -> Color {
        match (Parts::of(t), t.scheme) {
            (Parts::Lines, Scheme::Dark) => Color::hex(0x10131A),
            (Parts::Lines, Scheme::Light) => Color::hex(0xF7F8FA),
            (Parts::Surfaces, Scheme::Dark) => Color::hex(0x12151C),
            (Parts::Surfaces, Scheme::Light) => Color::hex(0xFFFFFF),
        }
    }

    /// The 1 px line round a well: a border token in Lines, none in Surfaces.
    pub fn well_line(t: &Theme) -> Color {
        match (Parts::of(t), t.scheme) {
            (Parts::Surfaces, _) => Color::TRANSPARENT,
            (Parts::Lines, Scheme::Dark) => Color::new(1.0, 1.0, 1.0, 0.09),
            (Parts::Lines, Scheme::Light) => Color::new(0.059, 0.09, 0.165, 0.13),
        }
    }

    /// A part's filled surface in Surfaces: a step off the island it sits in.
    pub fn surface(t: &Theme) -> Color {
        match t.scheme {
            Scheme::Dark => Color::hex(0x1B1F29),
            Scheme::Light => Color::hex(0xF4F6F9),
        }
    }

    /// A table's header row: the grey of a title strip, under the muted words. Bars are grey
    /// and what they head is dark: grey, black, grey down a pane, never grey on a lighter grey.
    /// A tint, so it reads the same on the canvas and on a surface; never the accent.
    pub fn head(t: &Theme) -> Color {
        match t.scheme {
            Scheme::Dark => Color::new(1.0, 1.0, 1.0, 0.06),
            Scheme::Light => Color::new(0.059, 0.09, 0.165, 0.06),
        }
    }

    /// [`head`] as a solid colour on an island: what a header that stays in place while rows
    /// scroll under it is filled with, so the rows do not show through.
    pub fn head_solid(t: &Theme) -> Color {
        crate::scroll::over(head(t), island(t))
    }

    /// A part's title strip: a tint over the canvas or the surface under it.
    pub fn strip(t: &Theme) -> Color {
        match t.scheme {
            Scheme::Dark => Color::new(1.0, 1.0, 1.0, 0.06),
            Scheme::Light => Color::new(0.059, 0.09, 0.165, 0.045),
        }
    }

    /// The one selection: a selected row, the active tab, the page in a nav.
    pub fn selection(t: &Theme) -> Color {
        t.colors.accent.with_alpha(match t.scheme {
            Scheme::Dark => 0.14,
            Scheme::Light => 0.10,
        })
    }

    /// Under the pointer.
    pub fn hover(t: &Theme) -> Color {
        t.colors.text_strong.with_alpha(0.06)
    }

    /// Held down.
    pub fn pressed(t: &Theme) -> Color {
        t.colors.text_strong.with_alpha(0.1)
    }

    /// A focused field's line: neutral, 1 px; the caret shows the place, not the accent.
    pub fn field_focus(t: &Theme) -> Color {
        t.colors.text_strong.with_alpha(match t.scheme {
            Scheme::Dark => 0.28,
            Scheme::Light => 0.32,
        })
    }

    /// A find match in a shown text (Tern: amber at 34 %).
    pub fn find_mark(t: &Theme) -> Color {
        hue(t, Hue::Yellow).with_alpha(0.34)
    }

    /// The current find match (Tern: the accent at 34 %).
    pub fn find_current(t: &Theme) -> Color {
        t.colors.accent.with_alpha(0.34)
    }

    /// The dim under a popup: the theme's high shadow at twice its strength, at most half.
    pub fn scrim(t: &Theme) -> Color {
        let s = t.shadows.high.color;
        s.with_alpha((s.a * 2.0).min(0.5))
    }

    /// A mark colour a person picks (a tab's colour): Apple's system colours.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Hue {
        Red,
        Orange,
        Yellow,
        Green,
        Blue,
        Purple,
        Pink,
    }

    pub fn hue(t: &Theme, h: Hue) -> Color {
        let dark = t.scheme == Scheme::Dark;
        Color::hex(match (h, dark) {
            (Hue::Red, false) => 0xFF3B30,
            (Hue::Red, true) => 0xFF453A,
            (Hue::Orange, false) => 0xFF9500,
            (Hue::Orange, true) => 0xFF9F0A,
            (Hue::Yellow, false) => 0xFFCC00,
            (Hue::Yellow, true) => 0xFFD60A,
            (Hue::Green, false) => 0x34C759,
            (Hue::Green, true) => 0x30D158,
            (Hue::Blue, false) => 0x007AFF,
            (Hue::Blue, true) => 0x0A84FF,
            (Hue::Purple, false) => 0xAF52DE,
            (Hue::Purple, true) => 0xBF5AF2,
            (Hue::Pink, false) => 0xFF2D55,
            (Hue::Pink, true) => 0xFF375F,
        })
    }
}

#[cfg(test)]
mod tests {
    use weft::CornerStyle;
    use weft::kit::foundations::Inset;

    use super::*;
    use crate::theme::{Look, penta_pair};

    #[test]
    fn a_popups_corner_is_concentric_with_the_rows_in_it_in_every_corner_style() {
        for corners in [CornerStyle::Round, CornerStyle::Soft, CornerStyle::Sharp] {
            let t = penta_pair(Look {
                corners,
                ..Look::default()
            })
            .1;
            let tk = Tokens::of(&t);
            let want = if corners == CornerStyle::Sharp {
                0.0
            } else {
                Inset::of(&t).outer()
            };
            assert_eq!(tk.radius.popup, want, "{corners:?}");
        }
    }
}
