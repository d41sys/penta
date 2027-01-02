//! The Appearance settings: what React's `Appearance` keeps for the window chrome, saved as JSON
//! in the settings file's `appearance` group and applied to the themes and the shell's layout.

use serde::{Deserialize, Deserializer, Serialize};
use weft::{Act, CornerStyle, Density, Scheme, SchemeChoice, Theme};

use ui::theme::{self, Accent, BASE_FONT_SIZE, FONT_SIZE_RANGE, Look};
use ui::tokens::Parts;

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

    /// The key of the name.
    pub fn label(self) -> &'static str {
        match self {
            ThemePref::System => "shell.appearance.theme_pref_system",
            ThemePref::Dark => "shell.appearance.theme_pref_dark",
            ThemePref::Light => "shell.appearance.theme_pref_light",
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

/// The language of the window's words: the system's, or one the person chose.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    /// The first of the system's preferred languages that has words (`locales/`).
    #[default]
    System,
    English,
    Vietnamese,
}

impl Language {
    pub const ALL: [Language; 3] = [Language::System, Language::English, Language::Vietnamese];

    /// The key of the name the language is shown by. A language is named in itself, so that a
    /// person who cannot read the window's words finds theirs.
    pub fn label(self) -> &'static str {
        match self {
            Language::System => "settings.general.language_system",
            Language::English => "settings.general.language_english",
            Language::Vietnamese => "settings.general.language_vietnamese",
        }
    }

    /// The languages to tell the window, `None` to follow the system's.
    pub(crate) fn locales(self) -> Option<Vec<String>> {
        match self {
            Language::System => None,
            Language::English => Some(vec!["en".to_string()]),
            Language::Vietnamese => Some(vec!["vi".to_string()]),
        }
    }

    /// Whether this is the default, which the settings file leaves out.
    fn is_system(&self) -> bool {
        *self == Language::System
    }
}

/// React's `appearance.tabsPosition`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TabsPlace {
    #[default]
    Top,
    Side,
}

/// When a pane shows its title bar (name, sections, actions, grip, close).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaneHeaders {
    #[default]
    Always,
    /// Only while the tab has more than one pane.
    WhenSplit,
    Never,
}

impl PaneHeaders {
    pub const ALL: [PaneHeaders; 3] = [
        PaneHeaders::Never,
        PaneHeaders::WhenSplit,
        PaneHeaders::Always,
    ];

    pub fn label(self) -> &'static str {
        match self {
            PaneHeaders::Always => "shell.appearance.pane_headers_always",
            PaneHeaders::WhenSplit => "shell.appearance.pane_headers_when_split",
            PaneHeaders::Never => "shell.appearance.pane_headers_never",
        }
    }

    /// Whether a pane in a tab of `panes` panes draws its title bar.
    pub fn shown(self, panes: usize) -> bool {
        match self {
            PaneHeaders::Always => true,
            PaneHeaders::WhenSplit => panes > 1,
            PaneHeaders::Never => false,
        }
    }
}

/// Whether the window follows the system's "reduce motion", or the person decides.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotionPref {
    #[default]
    System,
    Reduced,
    Full,
}

impl MotionPref {
    pub const ALL: [MotionPref; 3] = [MotionPref::System, MotionPref::Reduced, MotionPref::Full];

    pub fn label(self) -> &'static str {
        match self {
            MotionPref::System => "shell.appearance.motion_pref_system",
            MotionPref::Reduced => "shell.appearance.motion_pref_reduced",
            MotionPref::Full => "shell.appearance.motion_pref_full",
        }
    }

    /// What to tell the window; `None` leaves the system's setting in charge.
    fn reduced(self) -> Option<bool> {
        match self {
            MotionPref::System => None,
            MotionPref::Reduced => Some(true),
            MotionPref::Full => Some(false),
        }
    }
}

/// The widgets of the status bar, each shown or hidden.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FooterWidgets {
    pub path: bool,
    pub branch: bool,
    pub memory: bool,
    pub proxy: bool,
}

impl Default for FooterWidgets {
    fn default() -> FooterWidgets {
        FooterWidgets {
            path: true,
            branch: true,
            memory: true,
            proxy: true,
        }
    }
}

/// How wide the Agent pane's message column grows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatWidth {
    Narrow,
    #[default]
    Default,
    Wide,
    /// The whole pane, less its inset.
    Full,
}

impl ChatWidth {
    pub const ALL: [ChatWidth; 4] = [
        ChatWidth::Narrow,
        ChatWidth::Default,
        ChatWidth::Wide,
        ChatWidth::Full,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ChatWidth::Narrow => "shell.appearance.chat_width_narrow",
            ChatWidth::Default => "shell.appearance.chat_width_default",
            ChatWidth::Wide => "shell.appearance.chat_width_wide",
            ChatWidth::Full => "shell.appearance.chat_width_full",
        }
    }

    /// The column's widest, px.
    pub fn max_px(self) -> f32 {
        match self {
            ChatWidth::Narrow => 600.0,
            ChatWidth::Default => 760.0,
            ChatWidth::Wide => 960.0,
            ChatWidth::Full => f32::INFINITY,
        }
    }
}

/// The terminal's text size, in px more or less than the interface's small text.
pub const TERMINAL_TEXT_RANGE: (i8, i8) = (-3, 6);

/// The room between panes, and between panes and the window's edge, in px.
pub const PANE_GAP_RANGE: (u8, u8) = (0, 16);
pub const EDGE_GAP_RANGE: (u8, u8) = (0, 24);
/// The defaults the stage was drawn with.
pub const PANE_GAP: u8 = 8;
pub const EDGE_GAP: u8 = 8;

pub const DENSITIES: [(Density, &str); 3] = [
    (Density::Compact, "shell.appearance.density_compact"),
    (Density::Default, "shell.appearance.density_default"),
    (Density::Comfortable, "shell.appearance.density_comfortable"),
];

pub const CORNERS: [(CornerStyle, &str); 3] = [
    (CornerStyle::Sharp, "shell.appearance.corners_sharp"),
    (CornerStyle::Soft, "shell.appearance.corners_soft"),
    (CornerStyle::Round, "shell.appearance.corners_round"),
];

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(from = "Saved", into = "Saved")]
pub struct Appearance {
    pub theme: ThemePref,
    pub look: Look,
    pub tabs: TabsPlace,
    /// The status bar along the window's bottom edge.
    pub status_bar: bool,
    /// Which widgets the status bar shows.
    pub footer: FooterWidgets,
    /// The gutter between two panes, px (the Surfaces look).
    pub pane_gap: u8,
    /// The room between the panes and the window's edge, px (the Surfaces look).
    pub edge_gap: u8,
    pub pane_headers: PaneHeaders,
    /// Fade the panes that do not hold the focus, while a tab has several.
    pub dim_unfocused: bool,
    pub motion: MotionPref,
    /// Start-up: reopen the tabs the workspace had, rather than one HTTP History tab.
    pub restore_tabs: bool,
    /// The system tells when a long job ends while the person is in another app.
    pub notify_jobs: bool,
    /// The language of the words.
    pub language: Language,
    /// The Agent pane's message column.
    pub chat_width: ChatWidth,
    /// The terminal's text size relative to the interface's small text, px.
    pub terminal_text: i8,
}

impl Default for Appearance {
    fn default() -> Appearance {
        Appearance {
            theme: ThemePref::System,
            look: Look::default(),
            tabs: TabsPlace::Top,
            status_bar: true,
            footer: FooterWidgets::default(),
            pane_gap: PANE_GAP,
            edge_gap: EDGE_GAP,
            pane_headers: PaneHeaders::Always,
            dim_unfocused: false,
            motion: MotionPref::System,
            restore_tabs: true,
            notify_jobs: true,
            language: Language::System,
            chat_width: ChatWidth::Default,
            terminal_text: 0,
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
    density: Option<String>,
    #[serde(deserialize_with = "or_default")]
    corners: Option<String>,
    #[serde(deserialize_with = "or_default")]
    ui_font_size: Option<f32>,
    #[serde(deserialize_with = "or_default")]
    tabs_position: TabsPlace,
    #[serde(deserialize_with = "or_default")]
    parts: Parts,
    /// `None` in a file from before the status bar: shown.
    #[serde(deserialize_with = "or_default")]
    status_bar: Option<bool>,
    #[serde(deserialize_with = "or_default")]
    footer: FooterWidgets,
    /// `None` in a file from before the setting: the default gap.
    #[serde(deserialize_with = "or_default")]
    pane_gap: Option<u8>,
    #[serde(deserialize_with = "or_default")]
    edge_gap: Option<u8>,
    #[serde(deserialize_with = "or_default")]
    pane_headers: PaneHeaders,
    #[serde(deserialize_with = "or_default")]
    dim_unfocused: bool,
    #[serde(deserialize_with = "or_default")]
    motion: MotionPref,
    #[serde(deserialize_with = "or_default")]
    restore_tabs: Option<bool>,
    #[serde(deserialize_with = "or_default")]
    notify_jobs: Option<bool>,
    #[serde(
        deserialize_with = "or_default",
        skip_serializing_if = "Language::is_system"
    )]
    language: Language,
    #[serde(deserialize_with = "or_default")]
    chat_width: ChatWidth,
    #[serde(deserialize_with = "or_default")]
    terminal_text: i8,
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

impl From<Saved> for Appearance {
    fn from(saved: Saved) -> Appearance {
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
                parts: saved.parts,
            },
            tabs: saved.tabs_position,
            status_bar: saved.status_bar.unwrap_or(true),
            footer: saved.footer,
            pane_gap: saved
                .pane_gap
                .map_or(PANE_GAP, |px| px.clamp(PANE_GAP_RANGE.0, PANE_GAP_RANGE.1)),
            edge_gap: saved
                .edge_gap
                .map_or(EDGE_GAP, |px| px.clamp(EDGE_GAP_RANGE.0, EDGE_GAP_RANGE.1)),
            pane_headers: saved.pane_headers,
            dim_unfocused: saved.dim_unfocused,
            motion: saved.motion,
            restore_tabs: saved.restore_tabs.unwrap_or(true),
            notify_jobs: saved.notify_jobs.unwrap_or(true),
            language: saved.language,
            chat_width: saved.chat_width,
            terminal_text: saved
                .terminal_text
                .clamp(TERMINAL_TEXT_RANGE.0, TERMINAL_TEXT_RANGE.1),
        }
    }
}

impl From<Appearance> for Saved {
    fn from(a: Appearance) -> Saved {
        Saved {
            theme: a.theme,
            accent: Some(a.look.accent.id().to_string()),
            density: Some(density_id(a.look.density).to_string()),
            corners: Some(corners_id(a.look.corners).to_string()),
            ui_font_size: (a.look.font_size != BASE_FONT_SIZE).then_some(a.look.font_size),
            tabs_position: a.tabs,
            parts: a.look.parts,
            status_bar: Some(a.status_bar),
            footer: a.footer,
            pane_gap: Some(a.pane_gap),
            edge_gap: Some(a.edge_gap),
            pane_headers: a.pane_headers,
            dim_unfocused: a.dim_unfocused,
            motion: a.motion,
            restore_tabs: Some(a.restore_tabs),
            notify_jobs: Some(a.notify_jobs),
            language: a.language,
            chat_width: a.chat_width,
            terminal_text: a.terminal_text,
        }
    }
}

impl Appearance {
    pub fn themes(self) -> (Theme, Theme) {
        theme::penta_pair(self.look)
    }

    /// Apply the themes, the scheme choice and the language to the window now.
    pub fn apply(self, act: &mut Act) {
        let (light, dark) = self.themes();
        act.set_themes(light, dark);
        act.set_scheme(self.theme.choice());
        if let Some(reduced) = self.motion.reduced() {
            act.set_reduced_motion(reduced);
        }
        act.set_locales(self.language.locales());
    }

    /// The theme the top bar's sun/moon switches to from `now`.
    pub fn flipped(now: Scheme) -> ThemePref {
        match now {
            Scheme::Dark => ThemePref::Light,
            Scheme::Light => ThemePref::Dark,
        }
    }

    /// Whether the panes sit flush, parted by hairlines and with no gap, corner or edge: the
    /// Lines look. The Surfaces look has islands.
    pub fn flush(self) -> bool {
        self.look.parts == Parts::Lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The saved JSON read back; anything unreadable keeps its default.
    fn parse(raw: &str) -> Appearance {
        serde_json::from_str(raw).unwrap_or_default()
    }

    fn to_json(a: Appearance) -> String {
        serde_json::to_string(&a).unwrap_or_default()
    }

    #[test]
    fn the_newer_settings_read_back_and_an_older_file_takes_their_defaults() {
        let a = Appearance {
            footer: FooterWidgets {
                path: false,
                branch: true,
                memory: false,
                proxy: true,
            },
            pane_gap: 12,
            edge_gap: 0,
            pane_headers: PaneHeaders::Never,
            dim_unfocused: true,
            motion: MotionPref::Reduced,
            restore_tabs: false,
            notify_jobs: false,
            chat_width: ChatWidth::Wide,
            terminal_text: -2,
            ..Appearance::default()
        };
        assert_eq!(parse(&to_json(a)), a);

        let old = parse(
            r#"{"theme":"dark","accent":"rose","layout":"flush","density":"compact","corners":"soft","ui_font_size":15,"tabs_position":"side","status_bar":false}"#,
        );
        let d = Appearance::default();
        assert_eq!(old.theme, ThemePref::Dark);
        assert!(
            !old.status_bar,
            "what it had is kept, and the old layout key is ignored"
        );
        assert_eq!(
            (
                old.footer,
                old.pane_gap,
                old.edge_gap,
                old.pane_headers,
                old.dim_unfocused
            ),
            (
                d.footer,
                d.pane_gap,
                d.edge_gap,
                d.pane_headers,
                d.dim_unfocused
            )
        );
        assert_eq!(
            (
                old.motion,
                old.restore_tabs,
                old.chat_width,
                old.terminal_text
            ),
            (d.motion, d.restore_tabs, d.chat_width, d.terminal_text)
        );

        let wild = parse(r#"{"pane_gap":200,"edge_gap":200,"terminal_text":99}"#);
        assert_eq!(wild.pane_gap, PANE_GAP_RANGE.1);
        assert_eq!(wild.edge_gap, EDGE_GAP_RANGE.1);
        assert_eq!(wild.terminal_text, TERMINAL_TEXT_RANGE.1);
    }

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
        a.look.parts = Parts::Surfaces;
        a.tabs = TabsPlace::Side;
        a.status_bar = false;
        assert_eq!(parse(&to_json(a)), a);
        assert!(parse(r#"{"theme":"dark"}"#).status_bar);
        assert_eq!(
            parse(r#"{"theme":"dark"}"#).look.parts,
            Parts::Lines,
            "a file from before Parts reads as the default look"
        );
        assert_eq!(parse(r#"{"parts":"plaid"}"#).look.parts, Parts::Lines);

        let odd = parse(r#"{"accent":"plaid","ui_font_size":99,"theme":"dark"}"#);
        assert_eq!(odd.look.accent, Look::default().accent);
        assert_eq!(odd.look.font_size, FONT_SIZE_RANGE.1);
        assert_eq!(odd.theme, ThemePref::Dark);
        assert_eq!(parse("not json"), Appearance::default());
    }

    #[test]
    fn one_unreadable_field_keeps_the_others() {
        let a = parse(
            r#"{"theme":"sepia","accent":"rose","layout":"grid","density":"compact","ui_font_size":"big","tabs_position":"side"}"#,
        );
        assert_eq!(a.theme, ThemePref::System);
        assert_eq!(a.look.accent, Accent::Rose);
        assert_eq!(a.look.density, Density::Compact);
        assert_eq!(a.look.font_size, BASE_FONT_SIZE);
        assert_eq!(a.tabs, TabsPlace::Side);
    }
}
