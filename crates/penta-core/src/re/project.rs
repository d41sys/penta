//! The user's names and comments for one binary, keyed by address.
//!
//! The engine never touches the filesystem: a project serialises to and from a JSON string,
//! and callers store it at [`project_path`] inside the workspace through
//! `penta_policy::WorkspaceRoot`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::ReError;
use crate::static_re::sanitize_re_text;

/// Longest user name, in bytes.
pub const MAX_RE_USER_NAME_BYTES: usize = 128;
/// Longest user comment, in bytes.
pub const MAX_RE_COMMENT_BYTES: usize = 2048;
/// Most names (and, separately, most comments) one project holds.
pub const MAX_RE_PROJECT_ENTRIES: usize = 100_000;
/// Largest project file read back, in bytes.
pub const MAX_RE_PROJECT_BYTES: usize = 16 * 1024 * 1024;

const VERSION: u32 = 1;

/// Workspace-relative path of the project file for the binary with this BLAKE3 digest.
#[must_use]
pub fn project_path(binary_blake3: &str) -> String {
    format!("re/{binary_blake3}.json")
}

/// User names and comments for one binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Project {
    pub version: u32,
    pub binary_blake3: String,
    pub names: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
}

impl Project {
    #[must_use]
    pub fn new(binary_blake3: &str) -> Self {
        Self {
            version: VERSION,
            binary_blake3: binary_blake3.to_string(),
            names: BTreeMap::new(),
            comments: BTreeMap::new(),
        }
    }

    /// Parse a stored project, checking it belongs to `binary_blake3` and every entry is valid.
    pub fn from_json(text: &str, binary_blake3: &str) -> Result<Self, ReError> {
        if text.len() > MAX_RE_PROJECT_BYTES {
            return Err(ReError::Malformed(format!(
                "project file is {} bytes, more than {MAX_RE_PROJECT_BYTES}",
                text.len()
            )));
        }
        let p: Self = serde_json::from_str(text)
            .map_err(|e| ReError::Malformed(format!("project file is not valid: {e}")))?;
        if p.version != VERSION {
            return Err(ReError::Malformed(format!(
                "project file version {} is not supported",
                p.version
            )));
        }
        if p.binary_blake3 != binary_blake3 {
            return Err(ReError::Malformed(
                "project file belongs to a different binary".to_string(),
            ));
        }
        if p.names.len() > MAX_RE_PROJECT_ENTRIES || p.comments.len() > MAX_RE_PROJECT_ENTRIES {
            return Err(ReError::Limit(format!(
                "project file holds more than {MAX_RE_PROJECT_ENTRIES} entries"
            )));
        }
        for n in p.names.values() {
            validate_name(n)?;
        }
        for c in p.comments.values() {
            if c.len() > MAX_RE_COMMENT_BYTES || sanitize_re_text(c) != *c {
                return Err(ReError::Malformed(
                    "project file holds an invalid comment".to_string(),
                ));
            }
        }
        Ok(p)
    }

    /// The project as JSON. A project whose JSON would pass [`MAX_RE_PROJECT_BYTES`] is
    /// refused, since [`Project::from_json`] could not read it back.
    pub fn to_json(&self) -> Result<String, ReError> {
        let json =
            serde_json::to_string_pretty(self).map_err(|e| ReError::Malformed(e.to_string()))?;
        if json.len() > MAX_RE_PROJECT_BYTES {
            return Err(ReError::Limit(format!(
                "the project would be {} bytes, more than the {MAX_RE_PROJECT_BYTES} a project \
                 file may hold: remove some names or comments first",
                json.len()
            )));
        }
        Ok(json)
    }

    /// Name `addr`; an empty `name` removes the user name.
    pub fn rename(&mut self, addr: u64, name: &str) -> Result<(), ReError> {
        let name = name.trim();
        if name.is_empty() {
            self.names.remove(&addr);
            return Ok(());
        }
        validate_name(name)?;
        if !self.names.contains_key(&addr) && self.names.len() >= MAX_RE_PROJECT_ENTRIES {
            return Err(ReError::Limit(format!(
                "a project holds at most {MAX_RE_PROJECT_ENTRIES} names"
            )));
        }
        if let Some((&other, _)) = self.names.iter().find(|(a, n)| **a != addr && *n == name) {
            return Err(ReError::InvalidQuery(format!(
                "the name '{name}' is already used at {other:#x}"
            )));
        }
        self.names.insert(addr, name.to_string());
        Ok(())
    }

    /// Comment `addr`; an empty `text` removes the comment. Control and bidi characters are
    /// removed.
    pub fn comment(&mut self, addr: u64, text: &str) -> Result<(), ReError> {
        let text = sanitize_re_text(text.trim());
        if text.is_empty() {
            self.comments.remove(&addr);
            return Ok(());
        }
        if text.len() > MAX_RE_COMMENT_BYTES {
            return Err(ReError::InvalidQuery(format!(
                "a comment is at most {MAX_RE_COMMENT_BYTES} bytes"
            )));
        }
        if !self.comments.contains_key(&addr) && self.comments.len() >= MAX_RE_PROJECT_ENTRIES {
            return Err(ReError::Limit(format!(
                "a project holds at most {MAX_RE_PROJECT_ENTRIES} comments"
            )));
        }
        self.comments.insert(addr, text);
        Ok(())
    }
}

/// A user name: 1..=128 bytes of `[A-Za-z0-9_.$@:<>~-]`, not starting with a digit.
pub fn validate_name(name: &str) -> Result<(), ReError> {
    let ok_char = |c: char| c.is_ascii_alphanumeric() || "_.$@:<>~-".contains(c);
    if name.is_empty()
        || name.len() > MAX_RE_USER_NAME_BYTES
        || !name.chars().all(ok_char)
        || name.starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(ReError::InvalidQuery(format!(
            "'{}' is not a valid name: use 1 to {MAX_RE_USER_NAME_BYTES} letters, digits or _.$@:<>~- and do not start with a digit",
            sanitize_re_text(name).chars().take(64).collect::<String>()
        )));
    }
    Ok(())
}
