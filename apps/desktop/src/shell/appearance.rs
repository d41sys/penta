//! The Appearance settings: what React's `Appearance` keeps for the window chrome, saved as JSON
//! in the workspace's `weft_appearance` key and applied to the themes and the shell's layout.

use serde::{Deserialize, Deserializer, Serialize};
use weft::{Act, CornerStyle, Density, Scheme, SchemeChoice, Theme};

use crate::theme::{self, Accent, BASE_FONT_SIZE, FONT_SIZE_RANGE, Look};

/// React's `appearance.theme`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemePref {
    #[default]
    System,
    Dark,
    Light,
}

impl ThemePref {
    pub const ALL: [ThemePref; 3] = [ThemePref::System, ThemePref::Light, ThemePref::Dark];

    pub fn label(self) -> &'static str {
        match self {
            ThemePref::System => "System",
            ThemePref::Dark => "Dark",
            ThemePref::Light => "Light",
        }
    }

    pub(crate) fn choice(self) -> SchemeChoice {
        match self {
            ThemePref::System => SchemeChoice::System,
            ThemePref::Dark => SchemeChoice::Dark,
            ThemePref::Light => SchemeChoice::Light,
        }
    }
}

/// React's `appearance.layout`: floating islands, or flush panes with no gap, corner or edge.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layout {
    #[default]
    Islands,
    Flush,
}

/// React's `appearance.tabsPosition`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TabsPlace {
    #[default]
    Top,
    Side,
}

pub const DENSITIES: [(Density, &str); 3] = [
    (Density::Compact, "Compact"),
    (Density::Default, "Default"),
    (Density::Comfortable, "Comfortable"),
];

pub const CORNERS: [(CornerStyle, &str); 3] = [
    (CornerStyle::Sharp, "Sharp"),
    (CornerStyle::Soft, "Soft"),
    (CornerStyle::Round, "Round"),
];

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Appearance {
    pub theme: ThemePref,
    pub look: Look,
    pub layout: Layout,
    pub tabs: TabsPlace,
    /// The status bar along the window's bottom edge.
    pub status_bar: bool,
}

impl Default for Appearance {
    fn default() -> Appearance {
        Appearance {
            theme: ThemePref::System,
            look: Look::default(),
            layout: Layout::Islands,
            tabs: TabsPlace::Top,
            status_bar: true,
        }
    }
}

/// The saved form: ids as React writes them, so a hand-edited value reads plainly. A field
/// that does not read keeps its default alone; the others still read.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Saved {
    #[serde(deserialize_with = "or_default")]
    theme: ThemePref,
    #[serde(deserialize_with = "or_default")]
    accent: Option<String>,
    #[serde(deserialize_with = "or_default")]
    layout: Layout,
    #[serde(deserialize_with = "or_default")]
    density: Option<String>,
    #[serde(deserialize_with = "or_default")]
    corners: Option<String>,
    #[serde(deserialize_with = "or_default")]
    ui_font_size: Option<f32>,
    #[serde(deserialize_with = "or_default")]
    tabs_position: TabsPlace,
    /// `None` in a file from before the status bar: shown.
    #[serde(deserialize_with = "or_default")]
    status_bar: Option<bool>,
}

/// A saved field's value, or its default when the value is not one it takes.
fn or_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    let value = serde_json::Value::deserialize(d)?;
    Ok(T::deserialize(value).unwrap_or_default())
}

fn density_id(d: Density) -> &'static str {
    match d {
        Density::Compact => "compact",
        Density::Default => "default",
        Density::Comfortable => "comfortable",
    }
}

fn corners_id(c: CornerStyle) -> &'static str {
    match c {
        CornerStyle::Sharp => "sharp",
        CornerStyle::Soft => "soft",
        CornerStyle::Round => "round",
    }
}

impl Appearance {
    /// The saved JSON; anything unreadable keeps its default.
    pub fn parse(raw: &str) -> Appearance {
        let saved: Saved = serde_json::from_str(raw).unwrap_or_default();
        let base = Appearance::default();
        Appearance {
            theme: saved.theme,
            look: Look {
                accent: saved
                    .accent
                    .as_deref()
                    .and_then(Accent::from_id)
                    .unwrap_or(base.look.accent),
                density: DENSITIES
                    .iter()
                    .find(|(d, _)| saved.density.as_deref() == Some(density_id(*d)))
                    .map_or(base.look.density, |(d, _)| *d),
                corners: CORNERS
                    .iter()
                    .find(|(c, _)| saved.corners.as_deref() == Some(corners_id(*c)))
                    .map_or(base.look.corners, |(c, _)| *c),
                font_size: saved.ui_font_size.map_or(BASE_FONT_SIZE, |px| {
                    px.clamp(FONT_SIZE_RANGE.0, FONT_SIZE_RANGE.1)
                }),
            },
            layout: saved.layout,
            tabs: saved.tabs_position,
            status_bar: saved.status_bar.unwrap_or(true),
        }
    }

    pub fn to_json(self) -> String {
        let saved = Saved {
            theme: self.theme,
            accent: Some(self.look.accent.id().to_string()),
            layout: self.layout,
            density: Some(density_id(self.look.density).to_string()),
            corners: Some(corners_id(self.look.corners).to_string()),
            ui_font_size: (self.look.font_size != BASE_FONT_SIZE).then_some(self.look.font_size),
            tabs_position: self.tabs,
            status_bar: Some(self.status_bar),
        };
        serde_json::to_string(&saved).unwrap_or_default()
    }

    pub fn themes(self) -> (Theme, Theme) {
        theme::penta_pair(self.look)
    }

    /// Apply the themes and the scheme choice to the window now.
    pub fn apply(self, act: &mut Act) {
        let (light, dark) = self.themes();
        act.set_themes(light, dark);
        act.set_scheme(self.theme.choice());
    }

    /// The theme the top bar's sun/moon switches to from `now`.
    pub fn flipped(now: Scheme) -> ThemePref {
        match now {
            Scheme::Dark => ThemePref::Light,
            Scheme::Light => ThemePref::Dark,
        }
    }

    pub fn flush(self) -> bool {
        self.layout == Layout::Flush
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_appearance_reads_back_and_bad_values_fall_back() {
        let mut a = Appearance {
            theme: ThemePref::Light,
            ..Appearance::default()
        };
        a.look.accent = Accent::Rose;
        a.look.density = Density::Compact;
        a.look.corners = CornerStyle::Soft;
        a.look.font_size = 15.0;
        a.layout = Layout::Flush;
        a.tabs = TabsPlace::Side;
        a.status_bar = false;
        assert_eq!(Appearance::parse(&a.to_json()), a);
        assert!(Appearance::parse(r#"{"theme":"dark"}"#).status_bar);

        let odd = Appearance::parse(r#"{"accent":"plaid","ui_font_size":99,"theme":"dark"}"#);
        assert_eq!(odd.look.accent, Look::default().accent);
        assert_eq!(odd.look.font_size, FONT_SIZE_RANGE.1);
        assert_eq!(odd.theme, ThemePref::Dark);
        assert_eq!(Appearance::parse("not json"), Appearance::default());
    }

    #[test]
    fn one_unreadable_field_keeps_the_others() {
        let a = Appearance::parse(
            r#"{"theme":"sepia","accent":"rose","layout":"grid","density":"compact","ui_font_size":"big","tabs_position":"side"}"#,
        );
        assert_eq!(a.theme, ThemePref::System);
        assert_eq!(a.look.accent, Accent::Rose);
        assert_eq!(a.layout, Layout::Islands);
        assert_eq!(a.look.density, Density::Compact);
        assert_eq!(a.look.font_size, BASE_FONT_SIZE);
        assert_eq!(a.tabs, TabsPlace::Side);
    }
}
