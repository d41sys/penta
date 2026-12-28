//! Shared pure-data settings models, clamping/validation, and central catalog metadata.
//!
//! Zero file I/O, async runtime, SQLite, or GPU dependencies so CLI, desktop, daemon, and plugins
//! validate and persist one canonical schema.

pub mod editor;
pub mod file;
pub mod keymap;
pub mod layout;
pub mod profile;
pub mod rendering;
pub mod terminal;

/// One group of settings: a top-level key of the settings file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SettingGroup {
    /// The group's key in the settings file.
    pub id: &'static str,
    /// The workspace `kv` key earlier builds kept the group under, read once to bring a
    /// person's settings into the file.
    pub legacy_kv: &'static str,
}

/// Every group the settings file holds.
pub const SETTING_GROUPS: &[SettingGroup] = &[
    SettingGroup {
        id: APPEARANCE,
        legacy_kv: "weft_appearance",
    },
    SettingGroup {
        id: rendering::GROUP,
        legacy_kv: "weft_rendering_prefs_v1",
    },
    SettingGroup {
        id: layout::GROUP,
        legacy_kv: "weft_layout_prefs_v1",
    },
    SettingGroup {
        id: layout::PRESETS_GROUP,
        legacy_kv: "weft_layout_presets_v1",
    },
    SettingGroup {
        id: keymap::GROUP,
        legacy_kv: "weft_keyboard_prefs_v1",
    },
    SettingGroup {
        id: terminal::GROUP,
        legacy_kv: "weft_terminal_prefs",
    },
    SettingGroup {
        id: terminal::SECURITY_GROUP,
        legacy_kv: "weft_terminal_security_prefs_v1",
    },
    SettingGroup {
        id: editor::GROUP,
        legacy_kv: "weft_editor_prefs_v1",
    },
];

/// The appearance group. Its shape lives with the desktop's theme types.
pub const APPEARANCE: &str = "appearance";

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn setting_group_ids_and_keys_are_unique() {
        let mut ids = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for g in SETTING_GROUPS {
            assert!(ids.insert(g.id), "duplicate setting group id: {}", g.id);
            assert!(
                keys.insert(g.legacy_kv),
                "duplicate setting kv key: {}",
                g.legacy_kv
            );
        }
    }
}
