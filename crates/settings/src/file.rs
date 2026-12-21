//! The settings file: one JSON document, comments allowed, with a top-level key per group.
//!
//! The file holds only what differs from the defaults, so a setting that is in the file is one
//! the person changed. Edits made by the app keep the comments and the layout the person wrote.

use std::fmt;

use jsonc_parser::cst::{CstInputValue, CstObject, CstRootNode};
use jsonc_parser::{ParseOptions, parse_to_serde_value};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};

/// The file's name inside the per-user config directory.
pub const FILE_NAME: &str = "settings.json";

/// What a new settings file holds.
const TEMPLATE: &str = "\
// Penta settings. Change one in Settings or here: a saved edit applies at once.
// Only what differs from the defaults is kept in this file.
{}
";

/// JSON with comments and trailing commas, and nothing looser.
const OPTIONS: ParseOptions = ParseOptions {
    allow_comments: true,
    allow_trailing_commas: true,
    allow_loose_object_property_names: false,
    allow_missing_commas: false,
    allow_single_quoted_strings: false,
    allow_hexadecimal_numbers: false,
    allow_unary_plus_numbers: false,
    allow_bare_decimal_point_numbers: false,
    allow_non_finite_numbers: false,
    allow_extended_string_escapes: false,
};

/// Why the settings file, or one group of it, does not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SettingsError {
    /// The text is not JSON, or its top level is not an object.
    Syntax(String),
    /// A group's value is not one the group takes.
    Group { id: String, reason: String },
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SettingsError::Syntax(reason) => write!(f, "{FILE_NAME}: {reason}"),
            SettingsError::Group { id, reason } => write!(f, "{FILE_NAME}: \"{id}\": {reason}"),
        }
    }
}

impl std::error::Error for SettingsError {}

/// The settings file: its text as written, and the groups read from it.
#[derive(Clone, Debug, PartialEq)]
pub struct SettingsFile {
    text: String,
    root: Map<String, Value>,
}

impl Default for SettingsFile {
    /// A new file: a comment saying what it is, and every setting at its default.
    fn default() -> SettingsFile {
        SettingsFile {
            text: TEMPLATE.to_string(),
            root: Map::new(),
        }
    }
}

impl SettingsFile {
    /// Read `text`. An empty file is one with every setting at its default.
    pub fn parse(text: &str) -> Result<SettingsFile, SettingsError> {
        let root = match parse_to_serde_value::<Value>(text, &OPTIONS) {
            Ok(Value::Object(root)) => root,
            Ok(Value::Null) if text.trim().is_empty() => Map::new(),
            Ok(_) => {
                return Err(SettingsError::Syntax(
                    "the top level must be an object".to_string(),
                ));
            }
            Err(e) => return Err(SettingsError::Syntax(e.to_string())),
        };
        Ok(SettingsFile {
            text: text.to_string(),
            root,
        })
    }

    /// The file's text, as it is written to disk.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Group `id`. A group the file does not have is the default.
    pub fn group<T: DeserializeOwned + Default>(&self, id: &str) -> Result<T, SettingsError> {
        match self.root.get(id) {
            None => Ok(T::default()),
            Some(value) => T::deserialize(value).map_err(|e| SettingsError::Group {
                id: id.to_string(),
                reason: e.to_string(),
            }),
        }
    }

    /// What the file changes in group `id`: the group as written, `None` when it is not there.
    pub fn changed(&self, id: &str) -> Option<&Value> {
        self.root.get(id)
    }

    /// The ids of the groups the file changes, in the file's order.
    pub fn changed_groups(&self) -> impl Iterator<Item = &str> {
        self.root.keys().map(String::as_str)
    }

    /// Write `value` as group `id`, keeping only what differs from `T::default()`. Keys the
    /// group does not know, and every comment, stay as they are.
    pub fn set_group<T: Serialize + Default>(
        &mut self,
        id: &str,
        value: &T,
    ) -> Result<(), SettingsError> {
        let next = json_of(id, value)?;
        let default = json_of(id, &T::default())?;
        let cst = self.cst()?;
        let top = cst.object_value_or_set();
        match (&next, &default) {
            (Value::Object(next), Value::Object(default)) => {
                let written = self.root.get(id).and_then(Value::as_object);
                let changes = next.iter().any(|(key, value)| {
                    let at_default = default.get(key) == Some(value);
                    let now = written.and_then(|w| w.get(key));
                    if at_default {
                        now.is_some()
                    } else {
                        now != Some(value)
                    }
                });
                if !changes && (written.is_some() || !self.root.contains_key(id)) {
                    return Ok(());
                }
                let group = top.object_value_or_set(id);
                for (key, value) in next {
                    if default.get(key) == Some(value) {
                        if let Some(prop) = group.get(key) {
                            prop.remove();
                        }
                    } else {
                        put(&group, key, value, written.and_then(|w| w.get(key)));
                    }
                }
                if group.properties().is_empty()
                    && let Some(prop) = top.get(id)
                {
                    prop.remove();
                }
            }
            _ if next == default => {
                if let Some(prop) = top.get(id) {
                    prop.remove();
                }
            }
            _ => put(&top, id, &next, self.root.get(id)),
        }
        self.adopt(&cst)
    }

    /// Take group `id` out of the file: its settings are back at their defaults.
    pub fn remove_group(&mut self, id: &str) -> Result<(), SettingsError> {
        if !self.root.contains_key(id) {
            return Ok(());
        }
        let cst = self.cst()?;
        if let Some(prop) = cst.object_value().and_then(|top| top.get(id)) {
            prop.remove();
        }
        self.adopt(&cst)
    }

    fn cst(&self) -> Result<CstRootNode, SettingsError> {
        CstRootNode::parse(&self.text, &OPTIONS).map_err(|e| SettingsError::Syntax(e.to_string()))
    }

    /// Take the edited tree as the file's text.
    fn adopt(&mut self, cst: &CstRootNode) -> Result<(), SettingsError> {
        *self = SettingsFile::parse(&cst.to_string())?;
        Ok(())
    }
}

/// `value` as JSON. Through text, so an `f32` reads as the number written (`13.1`) and not as
/// its nearest `f64`.
fn json_of<T: Serialize>(id: &str, value: &T) -> Result<Value, SettingsError> {
    serde_json::to_string(value)
        .and_then(|text| serde_json::from_str(&text))
        .map_err(|e| SettingsError::Group {
            id: id.to_string(),
            reason: e.to_string(),
        })
}

/// Set `key` of `object` to `value`; `written` is what the file has there now. A value that
/// is already written keeps the text it was written with.
fn put(object: &CstObject, key: &str, value: &Value, written: Option<&Value>) {
    if written == Some(value) {
        return;
    }
    match object.get(key) {
        Some(prop) => prop.set_value(input(value)),
        None => {
            object.append(key, input(value));
        }
    }
}

fn input(value: &Value) -> CstInputValue {
    match value {
        Value::Null => CstInputValue::Null,
        Value::Bool(b) => CstInputValue::Bool(*b),
        Value::Number(n) => CstInputValue::Number(n.to_string()),
        Value::String(s) => CstInputValue::String(s.clone()),
        Value::Array(items) => CstInputValue::Array(items.iter().map(input).collect()),
        Value::Object(map) => {
            CstInputValue::Object(map.iter().map(|(k, v)| (k.clone(), input(v))).collect())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use serde::Deserialize;

    use super::*;

    #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
    #[serde(default)]
    struct Look {
        size: f32,
        dark: bool,
        font: String,
    }

    impl Default for Look {
        fn default() -> Look {
            Look {
                size: 13.0,
                dark: false,
                font: "Inter".to_string(),
            }
        }
    }

    #[test]
    fn a_new_file_reads_as_the_defaults() {
        let file = SettingsFile::default();
        assert_eq!(SettingsFile::parse(file.text()).unwrap(), file);
        assert_eq!(file.group::<Look>("look").unwrap(), Look::default());
        assert_eq!(SettingsFile::parse("").unwrap().changed("look"), None);
    }

    #[test]
    fn only_what_differs_from_the_default_is_written() {
        let mut file = SettingsFile::default();
        let look = Look {
            size: 13.1,
            ..Look::default()
        };
        file.set_group("look", &look).unwrap();
        assert_eq!(
            file.changed("look"),
            Some(&serde_json::json!({ "size": 13.1 }))
        );
        assert_eq!(file.group::<Look>("look").unwrap(), look);
        assert!(file.text().contains("\"size\": 13.1"), "{}", file.text());

        file.set_group("look", &Look::default()).unwrap();
        assert_eq!(file.changed("look"), None, "{}", file.text());
        assert_eq!(file.text(), SettingsFile::default().text());
    }

    #[test]
    fn an_edit_keeps_the_comments_and_the_keys_it_does_not_know() {
        let text = "{\n  // mine\n  \"look\": {\n    \"dark\": true, // at night\n    \"later\": 1\n  },\n  \"other\": [1, 2],\n}\n";
        let mut file = SettingsFile::parse(text).unwrap();
        let mut look: Look = file.group("look").unwrap();
        assert!(look.dark);
        look.font = "Menlo".to_string();
        file.set_group("look", &look).unwrap();
        let out = file.text();
        assert!(
            out.contains("// mine") && out.contains("// at night"),
            "{out}"
        );
        assert!(
            out.contains("\"later\": 1") && out.contains("\"other\": [1, 2]"),
            "{out}"
        );
        assert_eq!(file.group::<Look>("look").unwrap(), look);

        let before = out.to_string();
        file.set_group("look", &look).unwrap();
        assert_eq!(
            file.text(),
            before,
            "a save that changes nothing leaves the text alone"
        );
    }

    #[test]
    fn a_list_group_is_written_whole_and_removed_when_empty() {
        let mut file = SettingsFile::default();
        file.set_group("names", &vec!["a".to_string()]).unwrap();
        assert_eq!(file.group::<Vec<String>>("names").unwrap(), ["a"]);
        file.set_group("names", &Vec::<String>::new()).unwrap();
        assert_eq!(file.changed("names"), None);
        file.set_group(
            "look",
            &Look {
                dark: true,
                ..Look::default()
            },
        )
        .unwrap();
        file.remove_group("look").unwrap();
        assert_eq!(file.changed_groups().count(), 0);
    }

    #[test]
    fn what_does_not_read_says_where() {
        let err = SettingsFile::parse("{\n  \"look\": {\n").unwrap_err();
        assert!(matches!(err, SettingsError::Syntax(_)), "{err}");
        assert!(err.to_string().contains("line"), "{err}");
        assert!(SettingsFile::parse("[]").is_err());
        assert!(
            SettingsFile::parse("{ look: 1 }").is_err(),
            "bare keys are not JSON"
        );

        let file = SettingsFile::parse(r#"{ "look": { "size": "big" } }"#).unwrap();
        let err = file.group::<Look>("look").unwrap_err();
        assert!(
            err.to_string().starts_with("settings.json: \"look\": "),
            "{err}"
        );
    }
}
