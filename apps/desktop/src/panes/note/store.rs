//! What a note is on disk: Markdown files in the workspace, through the confined file functions.
//! The workspace note is `notes.md` (where the engagement notes always lived, so they are the
//! workspace note with nothing to move); every other note is `notes/<id>.md`, and
//! `notes/index.json` lists them with their titles and what each is attached to.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::panes::notes::{read_confined_workspace_file, write_confined_workspace_file};

pub(super) const WORKSPACE_PATH: &str = "notes.md";
const INDEX_PATH: &str = "notes/index.json";
/// The most notes the index lists.
pub(super) const MAX_NOTES: usize = 500;

/// What a note is attached to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Attach {
    /// A pane, by [`crate::panes::Pane::id`].
    Pane(String),
    /// An exchange of HTTP History, by its id.
    Request(i64),
    /// A finding, by its id.
    Finding(String),
}

impl Attach {
    /// Where the note stands, in words.
    pub fn words(&self) -> String {
        match self {
            Attach::Pane(id) => crate::panes::Pane::from_id(id)
                .map_or_else(|| format!("pane {id}"), |p| format!("{} pane", p.title())),
            Attach::Request(id) => format!("request #{id}"),
            Attach::Finding(id) => format!("finding {id}"),
        }
    }
}

/// One listed note.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub attach: Option<Attach>,
}

impl Meta {
    pub(super) fn path(&self) -> String {
        path_of(&self.id)
    }
}

pub(super) fn path_of(id: &str) -> String {
    format!("notes/{id}.md")
}

/// A note id from a clock reading: lowercase letters and digits, unique among `taken`.
pub(super) fn fresh_id(taken: &[Meta], now_ms: u64) -> String {
    let mut n = now_ms;
    loop {
        let id = format!("n{n:x}");
        if !taken.iter().any(|m| m.id == id) {
            return id;
        }
        n += 1;
    }
}

/// Everything read at once: the index, and the text of the workspace note and each listed one
/// (`None` where the file is not there yet).
pub(super) struct Loaded {
    pub(super) index: Vec<Meta>,
    pub(super) texts: Vec<(String, Option<String>)>,
}

pub(super) fn load_all(workspace: &Path) -> Result<Loaded, String> {
    let index = match read_confined_workspace_file(workspace, INDEX_PATH)? {
        Some(raw) => serde_json::from_str::<Vec<Meta>>(&raw)
            .map_err(|e| format!("notes/index.json is not readable: {e}"))?,
        None => Vec::new(),
    };
    let mut texts = vec![(
        WORKSPACE_PATH.to_string(),
        read_confined_workspace_file(workspace, WORKSPACE_PATH)?,
    )];
    for meta in index.iter().take(MAX_NOTES) {
        let path = meta.path();
        let text = read_confined_workspace_file(workspace, &path)?;
        texts.push((path, text));
    }
    Ok(Loaded { index, texts })
}

pub(super) fn save_index(workspace: &Path, index: &[Meta]) -> Result<(), String> {
    let raw = serde_json::to_string_pretty(index).map_err(|e| e.to_string())?;
    write_confined_workspace_file(workspace, INDEX_PATH, &raw)
}
