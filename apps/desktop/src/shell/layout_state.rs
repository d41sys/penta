//! Desktop layout runtime (parked panes deck, named presets, undo history, split equalization)
//! built on top of shared `penta-settings::layout` preference models.

pub use settings::layout::*;

use crate::panes::Block;

/// Runtime deck of parked panes + named presets + one-step rearrangement undo snapshot.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LayoutRuntime {
    pub parked: Vec<Block>,
    /// The pane floating over every tab, and the corner it sits in.
    pub floating: Option<(Block, ::workspace::Corner)>,
    /// The panes docked on the window's edges, beside every tab.
    pub docks: ::workspace::Docks<Block>,
    pub presets: Vec<LayoutSnapshot>,
    pub undo_snapshot: Option<LayoutSnapshot>,
}

impl LayoutRuntime {
    pub fn park(&mut self, pane: Block) -> bool {
        if self.parked.contains(&pane) {
            return false;
        }
        self.parked.push(pane);
        true
    }

    pub fn unpark(&mut self, pane: Block) -> bool {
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
            return Err(crate::i18n::text("shell.layout.preset_name_empty"));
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
            return Err(crate::i18n::format(
                "shell.layout.too_many_presets",
                &[("max", &MAX_LAYOUT_PRESETS)],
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

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::panes::Pane;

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
        assert!(rt.park(Pane::Terminal.into()));
        assert!(!rt.park(Pane::Terminal.into()));
        assert!(rt.unpark(Pane::Terminal.into()));
        assert!(!rt.unpark(Pane::Terminal.into()));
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
