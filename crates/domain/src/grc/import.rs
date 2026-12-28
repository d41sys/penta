//! Importing a control catalogue the user owns: an OSCAL catalog (JSON) or a simple CSV.
//!
//! The input is hostile until read. Every bound is checked while parsing, not after:
//! - the file is at most [`MAX_IMPORT_BYTES`] long;
//! - the JSON parser refuses nesting past 128 levels, and every group, control, part, property,
//!   parameter and choice counts toward [`MAX_IMPORT_NODES`] the moment it is read, so a file
//!   of millions of empty objects stops early instead of filling memory;
//! - a field of the wrong type is an error, not a guess;
//! - the walk of groups and controls stops at [`MAX_IMPORT_DEPTH`] levels;
//! - text is cut to the lengths of [`super::catalogue`], and the catalogue to
//!   [`MAX_CATALOGUE_CONTROLS`] controls.

use std::cell::Cell;
use std::collections::BTreeMap;

use serde::Deserialize;
use serde::de::{self, Deserializer};
use thiserror::Error;

use super::catalogue::{
    CatControl, Catalogue, CatalogueKind, MAX_CATALOGUE_CONTROLS, MAX_CATALOGUE_FAMILIES,
    MAX_ID_CHARS, MAX_NAME_CHARS, MAX_STATEMENT_CHARS, MAX_TITLE_CHARS, clip,
};

/// Longest file read (bytes). NIST's SP 800-53 catalog is about 10 MB.
pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;
/// Most JSON items (groups, controls, parts, props, parameters, choices) read.
pub const MAX_IMPORT_NODES: usize = 400_000;
/// Deepest nesting of groups, controls and parts walked.
pub const MAX_IMPORT_DEPTH: usize = 32;
/// Most CSV rows read.
pub const MAX_CSV_ROWS: usize = 50_000;
/// A statement longer than this many lines is cut.
const MAX_STATEMENT_LINES: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ImportError {
    #[error("the file is {size} bytes; catalogues over {max} bytes are not imported")]
    TooLarge { size: usize, max: usize },
    #[error("not a readable OSCAL catalog: {0}")]
    Json(String),
    #[error("the JSON has no \"catalog\" object: it is not an OSCAL catalog")]
    NotCatalog,
    #[error("not a readable CSV: {0}")]
    Csv(String),
    #[error("the catalogue has no controls")]
    Empty,
}

/// What differs between catalogues that share the OSCAL shape.
#[derive(Debug, Clone, Copy, Default)]
pub struct ImportOptions<'a> {
    /// Controls of these OSCAL classes are not controls of their own (CSF categories hold the
    /// subcategories that are).
    pub skip_classes: &'a [&'a str],
    /// A prefix stripped from every control id (SP 800-171's `SP_800_171_`).
    pub strip_id_prefix: Option<&'a str>,
}

// ---- Counted reading ------------------------------------------------------------------------

thread_local! {
    static NODES: Cell<usize> = const { Cell::new(0) };
}

/// A JSON item that counts toward [`MAX_IMPORT_NODES`] as it is read.
struct Counted<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Counted<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let n = NODES.with(|n| {
            n.set(n.get() + 1);
            n.get()
        });
        if n > MAX_IMPORT_NODES {
            return Err(de::Error::custom(format!(
                "more than {MAX_IMPORT_NODES} items"
            )));
        }
        T::deserialize(d).map(Counted)
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Doc {
    catalog: Option<Cat>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Cat {
    metadata: Meta,
    groups: Vec<Counted<Group>>,
    controls: Vec<Counted<Ctl>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Meta {
    title: Option<String>,
    version: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Group {
    id: Option<String>,
    title: Option<String>,
    groups: Vec<Counted<Group>>,
    controls: Vec<Counted<Ctl>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Ctl {
    id: Option<String>,
    class: Option<String>,
    title: Option<String>,
    props: Vec<Counted<Prop>>,
    params: Vec<Counted<Param>>,
    parts: Vec<Counted<Part>>,
    controls: Vec<Counted<Ctl>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Prop {
    name: Option<String>,
    value: Option<String>,
    class: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Param {
    id: Option<String>,
    label: Option<String>,
    select: Option<Select>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Select {
    choice: Vec<Counted<String>>,
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Part {
    name: Option<String>,
    prose: Option<String>,
    props: Vec<Counted<Prop>>,
    parts: Vec<Counted<Part>>,
}

// ---- OSCAL ----------------------------------------------------------------------------------

/// The catalogue in the OSCAL catalog JSON `bytes`, as `id` with `kind`.
///
/// # Errors
/// [`ImportError`] when the file is too large, is not JSON of the OSCAL catalog shape, has a
/// field of the wrong type, or holds no control.
pub fn import_oscal_catalog(
    bytes: &[u8],
    id: &str,
    kind: CatalogueKind,
    options: ImportOptions<'_>,
) -> Result<Catalogue, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge {
            size: bytes.len(),
            max: MAX_IMPORT_BYTES,
        });
    }
    NODES.with(|n| n.set(0));
    let doc: Doc = serde_json::from_slice(bytes).map_err(|e| ImportError::Json(e.to_string()))?;
    let cat = doc.catalog.ok_or(ImportError::NotCatalog)?;
    let mut b = Builder::new(options);
    for c in &cat.controls {
        b.control(&c.0, "", 0);
    }
    for g in &cat.groups {
        b.group(&g.0, "", 0);
    }
    if b.controls.is_empty() {
        return Err(ImportError::Empty);
    }
    let name = cat
        .metadata
        .title
        .as_deref()
        .map(|t| clip(t, MAX_NAME_CHARS))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| id.to_string());
    let version = cat
        .metadata
        .version
        .as_deref()
        .map(|v| clip(v, 40))
        .unwrap_or_default();
    Ok(b.finish(id, name, version, kind))
}

struct Builder<'a> {
    options: ImportOptions<'a>,
    families: Vec<String>,
    family_at: BTreeMap<String, u16>,
    controls: Vec<CatControl>,
}

impl<'a> Builder<'a> {
    fn new(options: ImportOptions<'a>) -> Self {
        Builder {
            options,
            families: Vec::new(),
            family_at: BTreeMap::new(),
            controls: Vec::new(),
        }
    }

    fn full(&self) -> bool {
        self.controls.len() >= MAX_CATALOGUE_CONTROLS
    }

    fn family(&mut self, name: &str) -> u16 {
        let name = if name.trim().is_empty() {
            "Controls"
        } else {
            name
        };
        if let Some(&at) = self.family_at.get(name) {
            return at;
        }
        // A catalogue of thousands of families keeps the first ones and folds the rest in the last.
        let at = if self.families.len() < MAX_CATALOGUE_FAMILIES {
            self.families.push(clip(name, MAX_NAME_CHARS));
            u16::try_from(self.families.len() - 1).unwrap_or(u16::MAX)
        } else {
            u16::try_from(self.families.len() - 1).unwrap_or(u16::MAX)
        };
        self.family_at.insert(name.to_string(), at);
        at
    }

    fn group(&mut self, g: &Group, parent: &str, depth: usize) {
        if depth >= MAX_IMPORT_DEPTH || self.full() {
            return;
        }
        let own = g
            .title
            .as_deref()
            .or(g.id.as_deref())
            .unwrap_or("")
            .trim()
            .to_string();
        let name = if own.is_empty() {
            parent.to_string()
        } else {
            own
        };
        for c in &g.controls {
            self.control(&c.0, &name, depth + 1);
        }
        for sub in &g.groups {
            self.group(&sub.0, &name, depth + 1);
        }
    }

    fn control(&mut self, c: &Ctl, family: &str, depth: usize) {
        if depth >= MAX_IMPORT_DEPTH || self.full() {
            return;
        }
        let withdrawn = c.props.iter().any(|p| {
            p.0.name.as_deref() == Some("status") && p.0.value.as_deref() == Some("withdrawn")
        });
        let skipped = withdrawn
            || c.class
                .as_deref()
                .is_some_and(|cl| self.options.skip_classes.contains(&cl));
        if !skipped && let Some(id) = control_id(c, &self.options) {
            let statement = statement_of(c);
            let title = match c.title.as_deref().map(str::trim) {
                Some(t) if !t.is_empty() && !t.eq_ignore_ascii_case(&id) => {
                    clip(t, MAX_TITLE_CHARS)
                }
                _ => clip(statement.lines().next().unwrap_or(&id), MAX_TITLE_CHARS),
            };
            let family = self.family(family);
            let maps = Vec::new();
            self.controls.push(CatControl {
                id,
                family,
                title,
                statement,
                maps,
            });
        }
        for sub in &c.controls {
            self.control(&sub.0, family, depth + 1);
        }
    }

    fn finish(self, id: &str, name: String, version: String, kind: CatalogueKind) -> Catalogue {
        let families = if self.families.is_empty() {
            vec!["Controls".to_string()]
        } else {
            self.families
        };
        Catalogue::new(
            id.to_string(),
            name,
            version,
            "Imported by the user".to_string(),
            "The user's own licensed copy; Penta does not redistribute it.".to_string(),
            kind,
            families,
            self.controls,
        )
    }
}

/// The identifier of a control: its short `label` property, else its OSCAL id.
fn control_id(c: &Ctl, options: &ImportOptions<'_>) -> Option<String> {
    let short = |p: &&Counted<Prop>| {
        p.0.name.as_deref() == Some("label")
            && p.0.value.as_deref().is_some_and(|v| {
                !v.is_empty() && v.chars().count() <= 32 && !v.contains(char::is_whitespace)
            })
    };
    let label = c
        .props
        .iter()
        .filter(short)
        .find(|p| p.0.class.is_none())
        .or_else(|| c.props.iter().find(short))
        .and_then(|p| p.0.value.clone());
    let raw = label.or_else(|| c.id.clone())?;
    let raw = options
        .strip_id_prefix
        .and_then(|p| raw.strip_prefix(p))
        .unwrap_or(&raw)
        .trim();
    if raw.is_empty() {
        return None;
    }
    Some(clip(raw, MAX_ID_CHARS))
}

/// The statement of a control: its `statement` parts as lines, sub-items indented, parameters
/// shown as `[Assignment: …]` or `[Selection: …]`.
fn statement_of(c: &Ctl) -> String {
    let params: BTreeMap<&str, &Param> = c
        .params
        .iter()
        .filter_map(|p| p.0.id.as_deref().map(|id| (id, &p.0)))
        .collect();
    let mut lines = Vec::new();
    for part in c
        .parts
        .iter()
        .filter(|p| p.0.name.as_deref() == Some("statement"))
    {
        part_lines(&part.0, &params, 0, &mut lines);
    }
    lines.truncate(MAX_STATEMENT_LINES);
    clip(&lines.join("\n"), MAX_STATEMENT_CHARS)
}

fn part_lines(part: &Part, params: &BTreeMap<&str, &Param>, depth: usize, out: &mut Vec<String>) {
    if depth >= MAX_IMPORT_DEPTH || out.len() >= MAX_STATEMENT_LINES {
        return;
    }
    let prose = part.prose.as_deref().map(str::trim).unwrap_or("");
    if !prose.is_empty() {
        let label = part
            .props
            .iter()
            .find(|p| p.0.name.as_deref() == Some("label"))
            .and_then(|p| p.0.value.as_deref())
            .filter(|l| l.chars().count() <= 6)
            .unwrap_or("");
        let text = resolve_params(prose, params);
        let indent = "  ".repeat(depth.saturating_sub(1));
        out.push(if label.is_empty() {
            format!("{indent}{text}")
        } else {
            format!("{indent}{label} {text}")
        });
    }
    for sub in &part.parts {
        part_lines(&sub.0, params, depth + 1, out);
    }
}

/// `{{ insert: param, ID }}` replaced by what the parameter asks for.
fn resolve_params(prose: &str, params: &BTreeMap<&str, &Param>) -> String {
    let mut out = String::with_capacity(prose.len());
    let mut rest = prose;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let inner = after[..end].trim();
        let id = inner
            .strip_prefix("insert:")
            .and_then(|r| r.trim().strip_prefix("param,"))
            .map(str::trim);
        match id.and_then(|id| params.get(id)) {
            Some(p) => out.push_str(&param_words(p)),
            None => out.push_str("[parameter]"),
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

fn param_words(p: &Param) -> String {
    if let Some(select) = &p.select {
        let choices: Vec<&str> = select
            .choice
            .iter()
            .take(12)
            .map(|c| c.0.as_str())
            .collect();
        if !choices.is_empty() {
            return format!("[Selection: {}]", choices.join("; "));
        }
    }
    match p.label.as_deref().map(str::trim).filter(|l| !l.is_empty()) {
        Some(label) => format!("[Assignment: {label}]"),
        None => "[parameter]".to_string(),
    }
}

// ---- CSV ------------------------------------------------------------------------------------

/// The catalogue in the CSV `bytes`: a header row naming an `id` column (`control`, `control id`)
/// and optionally `title` (`name`), `family` (`group`, `domain`) and `statement`
/// (`description`, `text`), then a row per control.
///
/// # Errors
/// [`ImportError`] when the file is too large, has no id column, or holds no control.
pub fn import_csv_catalogue(
    bytes: &[u8],
    id: &str,
    name: &str,
    kind: CatalogueKind,
) -> Result<Catalogue, ImportError> {
    if bytes.len() > MAX_IMPORT_BYTES {
        return Err(ImportError::TooLarge {
            size: bytes.len(),
            max: MAX_IMPORT_BYTES,
        });
    }
    let text = std::str::from_utf8(bytes).map_err(|e| ImportError::Csv(e.to_string()))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.contains('\0') {
        return Err(ImportError::Csv("the file holds NUL bytes".to_string()));
    }
    let rows = parse_csv(text, MAX_CSV_ROWS + 1)?;
    let mut rows = rows.into_iter();
    let header = rows
        .next()
        .ok_or_else(|| ImportError::Csv("the file is empty".to_string()))?;
    let find = |names: &[&str]| {
        header.iter().position(|h| {
            let h = h.trim().to_ascii_lowercase();
            names.contains(&h.as_str())
        })
    };
    let id_col =
        find(&["id", "control", "control id", "control_id", "identifier"]).ok_or_else(|| {
            ImportError::Csv("no id column: the first row must name one (id)".to_string())
        })?;
    let title_col = find(&["title", "name", "control name", "label"]);
    let family_col = find(&["family", "group", "domain", "category"]);
    let statement_col = find(&["statement", "description", "text", "requirement"]);
    let mut b = Builder::new(ImportOptions::default());
    for row in rows {
        if b.full() {
            break;
        }
        let cell = |col: Option<usize>| col.and_then(|c| row.get(c)).map_or("", |s| s.trim());
        let cid = clip(cell(Some(id_col)), MAX_ID_CHARS);
        if cid.is_empty() {
            continue;
        }
        let statement = clip(cell(statement_col), MAX_STATEMENT_CHARS);
        let title = match cell(title_col) {
            "" => clip(statement.lines().next().unwrap_or(&cid), MAX_TITLE_CHARS),
            t => clip(t, MAX_TITLE_CHARS),
        };
        let family = b.family(cell(family_col));
        b.controls.push(CatControl {
            id: cid,
            family,
            title,
            statement,
            maps: Vec::new(),
        });
    }
    if b.controls.is_empty() {
        return Err(ImportError::Empty);
    }
    let name = clip(name, MAX_NAME_CHARS);
    let name = if name.is_empty() {
        id.to_string()
    } else {
        name
    };
    Ok(b.finish(id, name, String::new(), kind))
}

/// RFC 4180 rows of `text`, at most `max_rows` of them.
pub(super) fn parse_csv(text: &str, max_rows: usize) -> Result<Vec<Vec<String>>, ImportError> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut chars = text.chars().peekable();
    let mut quoted = false;
    let mut field_started = false;
    while let Some(ch) = chars.next() {
        if quoted {
            match ch {
                '"' if chars.peek() == Some(&'"') => {
                    chars.next();
                    field.push('"');
                }
                '"' => quoted = false,
                _ => field.push(ch),
            }
            continue;
        }
        match ch {
            '"' if !field_started => {
                quoted = true;
                field_started = true;
            }
            ',' => {
                row.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                field_started = false;
                if row.iter().any(|f| !f.is_empty()) {
                    rows.push(std::mem::take(&mut row));
                } else {
                    row.clear();
                }
                if rows.len() >= max_rows {
                    return Ok(rows);
                }
            }
            _ => {
                field.push(ch);
                field_started = true;
            }
        }
    }
    if quoted {
        return Err(ImportError::Csv(
            "a quoted field is never closed".to_string(),
        ));
    }
    if field_started || !row.is_empty() {
        row.push(field);
        if row.iter().any(|f| !f.is_empty()) {
            rows.push(row);
        }
    }
    Ok(rows)
}

/// A catalogue id for an imported file named `name`: `import_` and a slug of the name.
#[must_use]
pub fn imported_id(name: &str) -> String {
    let mut slug = String::new();
    for ch in name.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch);
        } else if !slug.ends_with('_') && !slug.is_empty() {
            slug.push('_');
        }
        if slug.len() >= 40 {
            break;
        }
    }
    let slug = slug.trim_end_matches('_');
    if slug.is_empty() {
        "import_catalogue".to_string()
    } else {
        format!("import_{slug}")
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn import(json: &str) -> Result<Catalogue, ImportError> {
        import_oscal_catalog(
            json.as_bytes(),
            "t",
            CatalogueKind::Imported,
            ImportOptions::default(),
        )
    }

    #[test]
    fn an_oscal_catalog_is_flattened_with_statements_and_parameters() {
        let c = import(
            r##"{"catalog":{"metadata":{"title":"T","version":"1"},"groups":[{"id":"ac","title":"Access","controls":[
            {"id":"ac-1","title":"Policy","props":[{"name":"label","value":"AC-1"}],
             "params":[{"id":"p1","label":"people"}],
             "parts":[{"name":"statement","parts":[{"name":"item","props":[{"name":"label","value":"a."}],"prose":"Tell {{ insert: param, p1 }}."}]}],
             "controls":[{"id":"ac-1.1","title":"Sub","props":[{"name":"label","value":"AC-1(1)"}]}]}]}]}}"##,
        )
        .unwrap();
        assert_eq!(c.name, "T");
        assert_eq!(c.controls.len(), 2);
        assert_eq!(c.controls[0].id, "AC-1");
        assert_eq!(c.family_of(&c.controls[0]), "Access");
        assert_eq!(c.controls[0].statement, "a. Tell [Assignment: people].");
        assert_eq!(c.controls[1].id, "AC-1(1)");
    }

    #[test]
    fn a_hostile_catalogue_is_refused_not_followed() {
        // Too large.
        let big = vec![b' '; MAX_IMPORT_BYTES + 1];
        assert!(matches!(
            import_oscal_catalog(&big, "t", CatalogueKind::Imported, ImportOptions::default()),
            Err(ImportError::TooLarge { .. })
        ));
        // Too deep.
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(matches!(import(&deep), Err(ImportError::Json(_))));
        let deep_groups = format!(
            r#"{{"catalog":{}}}"#,
            r#"{"groups":["#.repeat(5_000) + &"]}".repeat(5_000)
        );
        assert!(matches!(import(&deep_groups), Err(ImportError::Json(_))));
        // Wrong types.
        assert!(matches!(
            import(r#"{"catalog":{"groups":"nope"}}"#),
            Err(ImportError::Json(_))
        ));
        assert!(matches!(
            import(r#"{"catalog":{"controls":[{"id":5}]}}"#),
            Err(ImportError::Json(_))
        ));
        assert!(matches!(import("[1,2,3]"), Err(ImportError::Json(_))));
    }

    #[test]
    fn millions_of_empty_items_stop_at_the_node_bound() {
        let items = "{},".repeat(MAX_IMPORT_NODES + 10);
        let json = format!(r#"{{"catalog":{{"controls":[{items}{{}}]}}}}"#);
        assert!(json.len() < MAX_IMPORT_BYTES);
        match import(&json) {
            Err(ImportError::Json(m)) => assert!(m.contains("items"), "{m}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_catalogue_keeps_at_most_the_control_bound() {
        let controls: Vec<String> = (0..MAX_CATALOGUE_CONTROLS + 50)
            .map(|i| format!(r#"{{"id":"c{i}"}}"#))
            .collect();
        let json = format!(r#"{{"catalog":{{"controls":[{}]}}}}"#, controls.join(","));
        let c = import(&json).unwrap();
        assert_eq!(c.controls.len(), MAX_CATALOGUE_CONTROLS);
    }

    #[test]
    fn huge_text_is_cut() {
        let long = "x".repeat(100_000);
        let json = format!(
            r#"{{"catalog":{{"controls":[{{"id":"{long}","title":"{long}","parts":[{{"name":"statement","prose":"{long}"}}]}}]}}}}"#
        );
        let c = import(&json).unwrap();
        assert!(c.controls[0].id.chars().count() <= MAX_ID_CHARS + 1);
        assert!(c.controls[0].title.chars().count() <= MAX_TITLE_CHARS + 1);
        assert!(c.controls[0].statement.chars().count() <= MAX_STATEMENT_CHARS + 1);
    }

    #[test]
    fn a_csv_with_quotes_and_a_bom_reads() {
        let csv = "\u{feff}id,title,family,statement\r\nAC-1,\"Policy, and \"\"procedure\"\"\",Access,\"Line one\nline two\"\r\n\r\nAC-2,Accounts,Access,\n";
        let c = import_csv_catalogue(csv.as_bytes(), "t", "Mine", CatalogueKind::Imported).unwrap();
        assert_eq!(c.controls.len(), 2);
        assert_eq!(c.controls[0].title, "Policy, and \"procedure\"");
        assert_eq!(c.controls[0].statement, "Line one\nline two");
        assert_eq!(c.families, vec!["Access".to_string()]);
    }

    #[test]
    fn a_hostile_csv_is_refused() {
        assert!(import_csv_catalogue(b"title\nx\n", "t", "n", CatalogueKind::Imported).is_err());
        assert!(import_csv_catalogue(b"id\n\"open", "t", "n", CatalogueKind::Imported).is_err());
        assert!(import_csv_catalogue(b"id\nA\0B\n", "t", "n", CatalogueKind::Imported).is_err());
        let rows = "id\n".to_string() + &"x\n".repeat(MAX_CSV_ROWS * 2);
        let c = import_csv_catalogue(rows.as_bytes(), "t", "n", CatalogueKind::Imported).unwrap();
        assert!(c.controls.len() <= MAX_CSV_ROWS);
    }

    #[test]
    fn imported_ids_are_slugs() {
        assert_eq!(imported_id("My SCF v2024.1!"), "import_my_scf_v2024_1");
        assert_eq!(imported_id("???"), "import_catalogue");
    }
}
