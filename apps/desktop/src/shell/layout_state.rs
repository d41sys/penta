//! Comprehensive layout preferences, parked panes deck, named layout snapshots,
//! pre-mutation undo history, and split ratio equalization.

use serde::{Deserialize, Serialize};

use super::Node;
use crate::panes::Pane;

/// Workspace KV key for persisted layout preferences.
pub const LAYOUT_PREFS_KV: &str = "weft_layout_prefs_v1";
/// Workspace KV key for persisted named layout presets.
pub const LAYOUT_PRESETS_KV: &str = "weft_layout_presets_v1";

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
            enabled: true,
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
            enabled: true,
        },
    ]
}

/// Comprehensive layout preferences persisted under [`LAYOUT_PREFS_KV`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LayoutPrefs {
    pub new_pane_placement: NewPanePlacement,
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
            new_pane_placement: NewPanePlacement::SplitRight,
            balance_splits_automatically: false,
            dim_unfocused_strength: 25,
            pane_padding_h: 8,
            pane_padding_v: 8,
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

/// Runtime deck of parked panes + named presets + one-step rearrangement undo snapshot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LayoutRuntime {
    pub parked: Vec<Pane>,
    pub presets: Vec<LayoutSnapshot>,
    pub undo_snapshot: Option<LayoutSnapshot>,
}

impl LayoutRuntime {
    pub fn park(&mut self, pane: Pane) -> bool {
        if self.parked.contains(&pane) {
            return false;
        }
        self.parked.push(pane);
        true
    }

    pub fn unpark(&mut self, pane: Pane) -> bool {
        if let Some(pos) = self.parked.iter().position(|p| *p == pane) {
            self.parked.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn save_preset(&mut self, mut snapshot: LayoutSnapshot) -> Result<(), String> {
        let trimmed = snapshot.name.trim().to_string();
        if trimmed.is_empty() {
            return Err("Preset name cannot be empty.".to_string());
        }
        snapshot.name = trimmed;
        let entry = snapshot;
        if let Some(existing) = self
            .presets
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(&entry.name))
        {
            *existing = entry;
            return Ok(());
        }
        if self.presets.len() >= MAX_LAYOUT_PRESETS {
            return Err(format!(
                "At most {MAX_LAYOUT_PRESETS} layout presets may be saved."
            ));
        }
        self.presets.push(entry);
        Ok(())
    }

    pub fn delete_preset(&mut self, name: &str) -> bool {
        let before = self.presets.len();
        self.presets.retain(|p| p.name != name);
        self.presets.len() != before
    }
}

/// Recursively equalize split ratios in a pane tree to `0.5`, returning whether any ratio changed.
pub fn equalize_node_ratios(node: &mut Node) -> bool {
    match node {
        Node::Leaf(_) => false,
        Node::Split(s) => {
            let mut changed = (s.ratio - 0.5).abs() > 0.001;
            s.ratio = 0.5;
            changed |= equalize_node_ratios(&mut s.first);
            changed |= equalize_node_ratios(&mut s.second);
            changed
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::shell::{Axis, SplitNode};

    #[test]
    fn normalizes_bounds_and_deduplicates_segments() {
        let raw = LayoutPrefs {
            dim_unfocused_strength: 99,
            pane_padding_h: 40,
            pane_padding_v: 30,
            side_tab_width: 90,
            status_segments: vec![
                StatusSegmentItem {
                    kind: StatusSegmentKind::ProxyState,
                    enabled: true,
                },
                StatusSegmentItem {
                    kind: StatusSegmentKind::ProxyState,
                    enabled: false,
                },
            ],
            ..LayoutPrefs::default()
        };
        let norm = raw.normalized();
        assert_eq!(norm.dim_unfocused_strength, DIM_STRENGTH_RANGE.1);
        assert_eq!(norm.pane_padding_h, PANE_PADDING_RANGE.1);
        assert_eq!(norm.pane_padding_v, PANE_PADDING_RANGE.1);
        assert_eq!(norm.side_tab_width, SIDE_TAB_WIDTH_RANGE.0);
        assert_eq!(norm.status_segments.len(), StatusSegmentKind::ALL.len());
        assert_eq!(norm.status_segments[0].kind, StatusSegmentKind::ProxyState);
        assert!(norm.status_segments[0].enabled);
    }

    #[test]
    fn segment_reorder_and_parked_deck() {
        let mut prefs = LayoutPrefs::default();
        let first = prefs.status_segments[0].kind;
        let second = prefs.status_segments[1].kind;
        assert!(prefs.move_segment(0, 1));
        assert_eq!(prefs.status_segments[0].kind, second);
        assert_eq!(prefs.status_segments[1].kind, first);
        assert!(!prefs.move_segment(0, -1));

        let mut rt = LayoutRuntime::default();
        assert!(rt.park(Pane::Terminal));
        assert!(!rt.park(Pane::Terminal));
        assert!(rt.unpark(Pane::Terminal));
        assert!(!rt.unpark(Pane::Terminal));
    }

    #[test]
    fn equalize_splits_resets_nested_ratios() {
        let mut tree = Node::Split(Box::new(SplitNode {
            id: 1,
            axis: Axis::Right,
            ratio: 0.72,
            first: Node::Leaf(Pane::History),
            second: Node::Split(Box::new(SplitNode {
                id: 2,
                axis: Axis::Down,
                ratio: 0.3,
                first: Node::Leaf(Pane::Repeater),
                second: Node::Leaf(Pane::Terminal),
            })),
        }));
        assert!(equalize_node_ratios(&mut tree));
        assert!(!equalize_node_ratios(&mut tree));
    }

    #[test]
    fn preset_save_overwrite_and_delete() {
        let mut rt = LayoutRuntime::default();
        let snap = LayoutSnapshot {
            name: "Web Audit".to_string(),
            tab_panes: vec![vec!["history".to_string(), "repeater".to_string()]],
            active_tab: 0,
            parked_panes: vec!["terminal".to_string()],
            saved_at_ms: 100,
        };
        rt.save_preset(snap.clone()).unwrap();
        assert_eq!(rt.presets.len(), 1);
        rt.save_preset(snap).unwrap();
        assert_eq!(rt.presets.len(), 1);
        assert!(rt.delete_preset("Web Audit"));
        assert!(rt.presets.is_empty());
    }
}
