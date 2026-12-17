//! Rendering engine settings: frame rate cap, VSync, frame queuing, backend preference,
//! typography/rasterization, surface color/opacity adjustments, cursor/scroll tuning,
//! and live rendering debug overlays.

use serde::{Deserialize, Serialize};

/// Workspace KV key for persisted rendering preferences.
pub const RENDERING_PREFS_KV: &str = "weft_rendering_prefs_v1";

pub const MAX_FRAMES_QUEUED_RANGE: (u8, u8) = (1, 3);
pub const LINE_HEIGHT_PCT_RANGE: (u16, u16) = (100, 200);
pub const CELL_WIDTH_PCT_RANGE: (u16, u16) = (85, 125);
pub const THICKENING_RANGE: (u8, u8) = (0, 100);
pub const PANE_OPACITY_RANGE: (u8, u8) = (50, 100);
pub const GLASS_FROST_RANGE: (u8, u8) = (0, 100);
pub const CONTRAST_PCT_RANGE: (u16, u16) = (75, 150);
pub const SATURATION_PCT_RANGE: (u16, u16) = (50, 150);
pub const GAMMA_PCT_RANGE: (u16, u16) = (80, 130);
pub const SCROLL_SPEED_PCT_RANGE: (u16, u16) = (25, 300);

/// Maximum frames per second Penta renders.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FrameRateCap {
    #[default]
    Display,
    Fps120,
    Fps60,
    Fps30,
}

impl FrameRateCap {
    pub const ALL: [FrameRateCap; 4] = [
        FrameRateCap::Display,
        FrameRateCap::Fps120,
        FrameRateCap::Fps60,
        FrameRateCap::Fps30,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FrameRateCap::Display => "Display",
            FrameRateCap::Fps120 => "120 fps",
            FrameRateCap::Fps60 => "60 fps",
            FrameRateCap::Fps30 => "30 fps",
        }
    }

    pub fn target_frame_ms(self) -> Option<f32> {
        match self {
            FrameRateCap::Display => None,
            FrameRateCap::Fps120 => Some(1000.0 / 120.0),
            FrameRateCap::Fps60 => Some(1000.0 / 60.0),
            FrameRateCap::Fps30 => Some(1000.0 / 30.0),
        }
    }
}

/// Graphics backend preference (takes effect on next launch).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RendererBackend {
    #[default]
    Auto,
    Gpu,
    SoftwareCpu,
}

impl RendererBackend {
    pub const ALL: [RendererBackend; 3] = [
        RendererBackend::Auto,
        RendererBackend::Gpu,
        RendererBackend::SoftwareCpu,
    ];

    pub fn label(self) -> &'static str {
        match self {
            RendererBackend::Auto => "Automatic",
            RendererBackend::Gpu => "GPU",
            RendererBackend::SoftwareCpu => "Software",
        }
    }
}

/// Terminal and code cursor geometry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CursorShape {
    #[default]
    Block,
    Bar,
    Underline,
}

impl CursorShape {
    pub const ALL: [CursorShape; 3] =
        [CursorShape::Block, CursorShape::Bar, CursorShape::Underline];

    pub fn label(self) -> &'static str {
        match self {
            CursorShape::Block => "Block",
            CursorShape::Bar => "Bar",
            CursorShape::Underline => "Underline",
        }
    }
}

/// Media-feature emulation override for testing high-contrast / reduced-motion / scheme layouts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaEmulation {
    #[default]
    None,
    ForceLight,
    ForceDark,
    ReducedMotion,
    MoreContrast,
}

impl MediaEmulation {
    pub const ALL: [MediaEmulation; 5] = [
        MediaEmulation::None,
        MediaEmulation::ForceLight,
        MediaEmulation::ForceDark,
        MediaEmulation::ReducedMotion,
        MediaEmulation::MoreContrast,
    ];

    pub fn label(self) -> &'static str {
        match self {
            MediaEmulation::None => "None",
            MediaEmulation::ForceLight => "Light",
            MediaEmulation::ForceDark => "Dark",
            MediaEmulation::ReducedMotion => "Reduced",
            MediaEmulation::MoreContrast => "Contrast",
        }
    }
}

/// Complete rendering preferences persisted under [`RENDERING_PREFS_KV`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RenderingPrefs {
    pub frame_rate_cap: FrameRateCap,
    pub vsync: bool,
    pub max_frames_queued: u8,
    pub backend: RendererBackend,
    pub anti_aliasing: bool,
    pub code_font_family: String,
    pub font_ligatures: bool,
    pub line_height_pct: u16,
    pub cell_width_pct: u16,
    pub thicken_text: bool,
    pub thickening_strength: u8,
    pub snap_text_to_pixels: bool,
    pub pane_opacity_pct: u8,
    pub glass_frost_pct: u8,
    pub contrast_pct: u16,
    pub saturation_pct: u16,
    pub gamma_pct: u16,
    pub cursor_shape: CursorShape,
    pub cursor_blink: bool,
    pub smooth_blink: bool,
    pub smooth_scrolling: bool,
    pub elastic_overscroll: bool,
    pub scroll_speed_pct: u16,
    pub show_frame_stats_hud: bool,
    pub paint_flashing: bool,
    pub layout_flashing: bool,
    pub layer_borders: bool,
    pub emulate_media: MediaEmulation,
}

impl Default for RenderingPrefs {
    fn default() -> RenderingPrefs {
        RenderingPrefs {
            frame_rate_cap: FrameRateCap::Display,
            vsync: true,
            max_frames_queued: 2,
            backend: RendererBackend::Auto,
            anti_aliasing: true,
            code_font_family: String::new(),
            font_ligatures: true,
            line_height_pct: 135,
            cell_width_pct: 100,
            thicken_text: false,
            thickening_strength: 30,
            snap_text_to_pixels: true,
            pane_opacity_pct: 100,
            glass_frost_pct: 0,
            contrast_pct: 100,
            saturation_pct: 100,
            gamma_pct: 100,
            cursor_shape: CursorShape::Block,
            cursor_blink: true,
            smooth_blink: true,
            smooth_scrolling: true,
            elastic_overscroll: true,
            scroll_speed_pct: 100,
            show_frame_stats_hud: false,
            paint_flashing: false,
            layout_flashing: false,
            layer_borders: false,
            emulate_media: MediaEmulation::None,
        }
    }
}

impl RenderingPrefs {
    pub fn normalized(mut self) -> RenderingPrefs {
        self.max_frames_queued = self
            .max_frames_queued
            .clamp(MAX_FRAMES_QUEUED_RANGE.0, MAX_FRAMES_QUEUED_RANGE.1);
        self.line_height_pct = self
            .line_height_pct
            .clamp(LINE_HEIGHT_PCT_RANGE.0, LINE_HEIGHT_PCT_RANGE.1);
        self.cell_width_pct = self
            .cell_width_pct
            .clamp(CELL_WIDTH_PCT_RANGE.0, CELL_WIDTH_PCT_RANGE.1);
        self.thickening_strength = self
            .thickening_strength
            .clamp(THICKENING_RANGE.0, THICKENING_RANGE.1);
        self.pane_opacity_pct = self
            .pane_opacity_pct
            .clamp(PANE_OPACITY_RANGE.0, PANE_OPACITY_RANGE.1);
        self.glass_frost_pct = self
            .glass_frost_pct
            .clamp(GLASS_FROST_RANGE.0, GLASS_FROST_RANGE.1);
        self.contrast_pct = self
            .contrast_pct
            .clamp(CONTRAST_PCT_RANGE.0, CONTRAST_PCT_RANGE.1);
        self.saturation_pct = self
            .saturation_pct
            .clamp(SATURATION_PCT_RANGE.0, SATURATION_PCT_RANGE.1);
        self.gamma_pct = self.gamma_pct.clamp(GAMMA_PCT_RANGE.0, GAMMA_PCT_RANGE.1);
        self.scroll_speed_pct = self
            .scroll_speed_pct
            .clamp(SCROLL_SPEED_PCT_RANGE.0, SCROLL_SPEED_PCT_RANGE.1);
        self
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn clamps_numeric_ranges_and_computes_frame_budgets() {
        let raw = RenderingPrefs {
            max_frames_queued: 9,
            line_height_pct: 50,
            cell_width_pct: 200,
            pane_opacity_pct: 10,
            contrast_pct: 400,
            scroll_speed_pct: 10,
            ..RenderingPrefs::default()
        };
        let norm = raw.normalized();
        assert_eq!(norm.max_frames_queued, 3);
        assert_eq!(norm.line_height_pct, 100);
        assert_eq!(norm.cell_width_pct, 125);
        assert_eq!(norm.pane_opacity_pct, 50);
        assert_eq!(norm.contrast_pct, 150);
        assert_eq!(norm.scroll_speed_pct, 25);
        assert!(FrameRateCap::Display.target_frame_ms().is_none());
        assert!((FrameRateCap::Fps60.target_frame_ms().unwrap() - 16.6667).abs() < 0.01);
    }
}
