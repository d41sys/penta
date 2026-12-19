//! Shared Files & Code Editor preferences (auto-save, line numbers, wrap, tab width, tree sort).

use serde::{Deserialize, Serialize};

/// The settings-file group holding the editor preferences.
pub const GROUP: &str = "editor";

pub const TAB_WIDTH_RANGE: (u8, u8) = (2, 8);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutoSaveMode {
    #[default]
    Off,
    AfterDelay,
    OnFocusChange,
}

impl AutoSaveMode {
    pub const ALL: [AutoSaveMode; 3] = [
        AutoSaveMode::Off,
        AutoSaveMode::AfterDelay,
        AutoSaveMode::OnFocusChange,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AutoSaveMode::Off => "Off",
            AutoSaveMode::AfterDelay => "After delay",
            AutoSaveMode::OnFocusChange => "On blur",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineNumberMode {
    Off,
    #[default]
    Absolute,
    Relative,
}

impl LineNumberMode {
    pub const ALL: [LineNumberMode; 3] = [
        LineNumberMode::Off,
        LineNumberMode::Absolute,
        LineNumberMode::Relative,
    ];

    pub fn label(self) -> &'static str {
        match self {
            LineNumberMode::Off => "Off",
            LineNumberMode::Absolute => "Absolute",
            LineNumberMode::Relative => "Relative",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileTreeSort {
    #[default]
    Name,
    ModifiedDesc,
}

impl FileTreeSort {
    pub const ALL: [FileTreeSort; 2] = [FileTreeSort::Name, FileTreeSort::ModifiedDesc];

    pub fn label(self) -> &'static str {
        match self {
            FileTreeSort::Name => "Name",
            FileTreeSort::ModifiedDesc => "Modified",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EditorPrefs {
    pub auto_save: AutoSaveMode,
    pub line_numbers: LineNumberMode,
    pub word_wrap: bool,
    pub tab_width: u8,
    pub render_whitespace: bool,
    pub tree_sort: FileTreeSort,
}

impl Default for EditorPrefs {
    fn default() -> Self {
        Self {
            auto_save: AutoSaveMode::Off,
            line_numbers: LineNumberMode::Absolute,
            word_wrap: false,
            tab_width: 4,
            render_whitespace: false,
            tree_sort: FileTreeSort::Name,
        }
    }
}

impl EditorPrefs {
    pub fn normalized(mut self) -> Self {
        self.tab_width = self.tab_width.clamp(TAB_WIDTH_RANGE.0, TAB_WIDTH_RANGE.1);
        self
    }
}
