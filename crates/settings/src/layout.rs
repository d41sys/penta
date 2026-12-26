//! Pure layout preference models, status-bar segment configuration, and serializable snapshots.

use serde::{Deserialize, Serialize};

/// The settings-file group holding the layout preferences.
pub const GROUP: &str = "layout";
/// The settings-file group holding the named layout presets.
pub const PRESETS_GROUP: &str = "layout_presets";

pub const PANE_PADDING_RANGE: (u8, u8) = (0, 24);
pub const DIM_STRENGTH_RANGE: (u8, u8) = (0, 60);
pub const SIDE_TAB_WIDTH_RANGE: (u16, u16) = (160, 360);
pub const MAX_LAYOUT_PRESETS: usize = 24;

/// Where a newly opened pane is placed relative to the focused pane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NewPanePlacement {
    #[default]
    SplitRight,
    SplitDown,
    NewTab,
    WhereItFits,
}

impl NewPanePlacement {
    pub const ALL: [NewPanePlacement; 4] = [
        NewPanePlacement::SplitRight,
        NewPanePlacement::SplitDown,
        NewPanePlacement::NewTab,
        NewPanePlacement::WhereItFits,
    ];

    pub fn label(self) -> &'static str {
        match self {
            NewPanePlacement::SplitRight => "Right",
            NewPanePlacement::SplitDown => "Below",
            NewPanePlacement::NewTab => "New tab",
            NewPanePlacement::WhereItFits => "Auto",
        }
    }
}

/// Visual separation style for status bar widgets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusBarStyle {
    #[default]
    Separated,
    Minimal,
    Flush,
}

impl StatusBarStyle {
    pub const ALL: [StatusBarStyle; 3] = [
        StatusBarStyle::Separated,
        StatusBarStyle::Minimal,
        StatusBarStyle::Flush,
    ];

    pub fn label(self) -> &'static str {
        match self {
            StatusBarStyle::Separated => "Separated",
            StatusBarStyle::Minimal => "Minimal",
            StatusBarStyle::Flush => "Flush",
        }
    }
}

/// Individual segment that can appear in the bottom status bar.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusSegmentKind {
    WorkspacePath,
    GitBranch,
    MemoryUsage,
    ProxyState,
    ActiveHost,
    SessionName,
    FrameStats,
    LogAlerts,
}

impl StatusSegmentKind {
    pub const ALL: [StatusSegmentKind; 8] = [
        StatusSegmentKind::WorkspacePath,
        StatusSegmentKind::GitBranch,
        StatusSegmentKind::MemoryUsage,
        StatusSegmentKind::ProxyState,
        StatusSegmentKind::ActiveHost,
        StatusSegmentKind::SessionName,
        StatusSegmentKind::FrameStats,
        StatusSegmentKind::LogAlerts,
    ];

    pub fn id(self) -> &'static str {
        match self {
            StatusSegmentKind::WorkspacePath => "workspace_path",
            StatusSegmentKind::GitBranch => "git_branch",
            StatusSegmentKind::MemoryUsage => "memory_usage",
            StatusSegmentKind::ProxyState => "proxy_state",
            StatusSegmentKind::ActiveHost => "active_host",
            StatusSegmentKind::SessionName => "session_name",
            StatusSegmentKind::FrameStats => "frame_stats",
            StatusSegmentKind::LogAlerts => "log_alerts",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            StatusSegmentKind::WorkspacePath => "Workspace folder",
            StatusSegmentKind::GitBranch => "Git branch",
            StatusSegmentKind::MemoryUsage => "Memory usage",
            StatusSegmentKind::ProxyState => "Proxy state",
            StatusSegmentKind::ActiveHost => "Active host",
            StatusSegmentKind::SessionName => "Session name",
            StatusSegmentKind::FrameStats => "Frame stats",
            StatusSegmentKind::LogAlerts => "Log alerts",
        }
    }
}

/// One configured status bar segment in display order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSegmentItem {
    pub kind: StatusSegmentKind,
    pub enabled: bool,
}

pub fn default_status_segments() -> Vec<StatusSegmentItem> {
    vec![
        StatusSegmentItem {
            kind: StatusSegmentKind::WorkspacePath,
            enabled: true,
        },
        StatusSegmentItem {
            kind: StatusSegmentKind::GitBranch,
            enabled: true,
        },
        StatusSegmentItem {
            kind: StatusSegmentKind::SessionName,
            enabled: false,
        },
        StatusSegmentItem {
            kind: StatusSegmentKind::ActiveHost,
            enabled: false,
        },
        StatusSegmentItem {
            kind: StatusSegmentKind::MemoryUsage,
            enabled: true,
        },
        StatusSegmentItem {
            kind: StatusSegmentKind::ProxyState,
            enabled: true,
        },
        StatusSegmentItem {
            kind: StatusSegmentKind::FrameStats,
            enabled: false,
        },
        StatusSegmentItem {
            kind: StatusSegmentKind::LogAlerts,
            enabled: false,
        },
    ]
}

/// Comprehensive layout preferences kept in the settings file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LayoutPrefs {
    pub new_pane_placement: NewPanePlacement,
    /// A note opens beside the focused pane instead of in a tab of its own.
    pub note_at_right: bool,
    pub balance_splits_automatically: bool,
    pub dim_unfocused_strength: u8,
    pub pane_padding_h: u8,
    pub pane_padding_v: u8,
    pub side_tab_width: u16,
    pub hide_side_tabs: bool,
    pub scroll_over_side_tabs: bool,
    pub number_side_tabs_across_sessions: bool,
    pub compact_folders: bool,
    pub reveal_active_file: bool,
    pub status_bar_style: StatusBarStyle,
    pub status_segments: Vec<StatusSegmentItem>,
}

impl Default for LayoutPrefs {
    fn default() -> LayoutPrefs {
        LayoutPrefs {
            new_pane_placement: NewPanePlacement::NewTab,
            note_at_right: false,
            balance_splits_automatically: false,
            dim_unfocused_strength: 40,
            pane_padding_h: 0,
            pane_padding_v: 0,
            side_tab_width: 220,
            hide_side_tabs: false,
            scroll_over_side_tabs: true,
            number_side_tabs_across_sessions: false,
            compact_folders: true,
            reveal_active_file: true,
            status_bar_style: StatusBarStyle::Separated,
            status_segments: default_status_segments(),
        }
    }
}

impl LayoutPrefs {
    /// Clamp all numeric settings and ensure every known status segment appears exactly once.
    pub fn normalized(mut self) -> LayoutPrefs {
        self.dim_unfocused_strength = self
            .dim_unfocused_strength
            .clamp(DIM_STRENGTH_RANGE.0, DIM_STRENGTH_RANGE.1);
        self.pane_padding_h = self
            .pane_padding_h
            .clamp(PANE_PADDING_RANGE.0, PANE_PADDING_RANGE.1);
        self.pane_padding_v = self
            .pane_padding_v
            .clamp(PANE_PADDING_RANGE.0, PANE_PADDING_RANGE.1);
        self.side_tab_width = self
            .side_tab_width
            .clamp(SIDE_TAB_WIDTH_RANGE.0, SIDE_TAB_WIDTH_RANGE.1);

        let mut deduped: Vec<StatusSegmentItem> = Vec::with_capacity(StatusSegmentKind::ALL.len());
        for item in self.status_segments {
            if !deduped.iter().any(|s| s.kind == item.kind) {
                deduped.push(item);
            }
        }
        for kind in StatusSegmentKind::ALL {
            if !deduped.iter().any(|s| s.kind == kind) {
                deduped.push(StatusSegmentItem {
                    kind,
                    enabled: false,
                });
            }
        }
        self.status_segments = deduped;
        self
    }

    pub fn move_segment(&mut self, index: usize, delta: isize) -> bool {
        let len = self.status_segments.len();
        if index >= len {
            return false;
        }
        let target = index as isize + delta;
        if target < 0 || target as usize >= len {
            return false;
        }
        self.status_segments.swap(index, target as usize);
        true
    }

    /// Unfocused pane opacity derived from `dim_unfocused_strength` (`0..=60`% dimming -> `1.0..=0.4`).
    pub fn unfocused_opacity(&self) -> f32 {
        let clamped = self
            .dim_unfocused_strength
            .clamp(DIM_STRENGTH_RANGE.0, DIM_STRENGTH_RANGE.1);
        1.0 - (f32::from(clamped) / 100.0)
    }
}

/// A named snapshot of open tab pane sets and parked panes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayoutSnapshot {
    pub name: String,
    pub tab_panes: Vec<Vec<String>>,
    pub active_tab: usize,
    pub parked_panes: Vec<String>,
    pub saved_at_ms: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_prefs_normalizes_ranges_segments_and_opacity() {
        let raw = LayoutPrefs {
            dim_unfocused_strength: 95,
            pane_padding_h: 99,
            side_tab_width: 90,
            status_segments: vec![StatusSegmentItem {
                kind: StatusSegmentKind::ProxyState,
                enabled: true,
            }],
            ..LayoutPrefs::default()
        };
        let norm = raw.normalized();
        assert_eq!(norm.dim_unfocused_strength, DIM_STRENGTH_RANGE.1);
        assert_eq!(norm.pane_padding_h, PANE_PADDING_RANGE.1);
        assert_eq!(norm.side_tab_width, SIDE_TAB_WIDTH_RANGE.0);
        assert_eq!(norm.status_segments.len(), StatusSegmentKind::ALL.len());
        assert!((norm.unfocused_opacity() - 0.4).abs() < 0.001);
    }
}
