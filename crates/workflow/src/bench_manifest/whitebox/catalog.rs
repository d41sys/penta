//! Reading an answer-key catalog.
//!
//! The corpus's catalogs are markdown in several shapes: one `File` line per entry or a
//! `Files` list, line numbers as `:24-55`, `(lines 24-55)`, `, line 5` or a separate `Lines`
//! bullet, several files joined by arrows, and (for one app) a table of files. An entry is a
//! heading followed by location lines; its labels are every file it names. A catalog that
//! parses to a different count than the corpus declares is refused by the loader, so a parser
//! miss cannot lower recall silently.

use serde_json::Value;

use super::{FileSpan, Label};
use crate::bench_manifest::ManifestError;

struct Entry {
    /// The heading carried a number (`VULN-3`, `7.`): the entry is a label even with no file.
    numbered: bool,
    id: String,
    title: String,
    category: String,
    loc_text: String,
}

/// `VULN-12: Title`, `V-3 - Title` or `7. Title` into (`12`, `Title`); a heading with no number
/// gets `L<ordinal>`.
fn split_heading(text: &str, ordinal: usize) -> (bool, String, String) {
    let text = text.trim().trim_matches('*').trim();
    let body = text
        .strip_prefix("VULN-")
        .or_else(|| text.strip_prefix("V-"))
        .unwrap_or(text);
    let digits = body.len() - body.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    if digits > 0 {
        let rest = body[digits..].trim_start();
        if let Some(t) = rest
            .strip_prefix([':', '.', ')', '-', '–', '—'])
            .or_else(|| rest.is_empty().then_some(rest))
        {
            return (
                true,
                body[..digits].to_string(),
                t.trim().trim_matches('*').trim().to_string(),
            );
        }
    }
    (false, format!("L{ordinal}"), text.to_string())
}

fn category_of(line: &str) -> Option<String> {
    let t = line.trim_start();
    let rest = t.strip_prefix("- ").or_else(|| t.strip_prefix("* "))?;
    let rest = rest.trim_start().strip_prefix("**Category")?;
    let rest = rest.trim_start_matches([':', '*']).trim();
    (!rest.is_empty()).then(|| rest.replace(['`', '*'], ""))
}

/// The text between backticks, with where each span starts and ends.
fn code_spans(text: &str) -> Vec<(usize, usize, &str)> {
    let mut out = Vec::new();
    let mut open: Option<usize> = None;
    for (i, c) in text.char_indices() {
        match (c, open) {
            ('\n', _) => open = None,
            ('`', None) => open = Some(i),
            ('`', Some(start)) => {
                out.push((start, i + 1, &text[start + 1..i]));
                open = None;
            }
            _ => {}
        }
    }
    out
}

/// Whether `line` opens a location bullet (`- **File**:`, `- **Files:**`, `- **Lines:**`).
fn is_location_bullet(line: &str) -> bool {
    let t = line.trim_start();
    let Some(rest) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) else {
        return false;
    };
    let rest = rest
        .trim_start()
        .trim_start_matches('*')
        .to_ascii_lowercase();
    ["file", "lines", "line", "location"]
        .iter()
        .any(|k| rest.starts_with(k))
}

fn path_of(span: &str) -> Option<(String, &str)> {
    let (path, rest) = match span
        .char_indices()
        .find(|(i, c)| *c == ':' && span[i + 1..].starts_with(|d: char| d.is_ascii_digit()))
    {
        Some((i, _)) => (&span[..i], &span[i + 1..]),
        None => (span, ""),
    };
    let ok = !path.is_empty()
        && !path.contains(char::is_whitespace)
        && !path.contains(['(', ')', '='])
        && !path.contains("://")
        && (path.contains('.') || path.contains('/'))
        && path.chars().any(|c| c.is_ascii_alphabetic());
    ok.then(|| (path.trim_start_matches("./").to_string(), rest))
}

/// The numbers and `N-M` ranges in `text`.
fn lines_in(text: &str) -> Vec<(u32, u32)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let number = |from: usize| {
        let len = bytes[from..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        (len > 0).then(|| (text[from..from + len].parse::<u32>().ok(), from + len))
    };
    while i < bytes.len() {
        let Some((first, end)) = number(i) else {
            i += 1;
            continue;
        };
        i = end;
        let mut last = first;
        let rest = text[end..].trim_start_matches(' ');
        if let Some(after) = rest.strip_prefix(['-', '–']) {
            let after = after.trim_start_matches(' ');
            let from = text.len() - after.len();
            if let Some((second, end2)) = number(from) {
                last = second;
                i = end2;
            }
        }
        if let (Some(a), Some(b)) = (first, last) {
            out.push((a.min(b), a.max(b)));
        }
    }
    out
}

/// Every file `text` names with the lines that follow it. With `free_numbers`, numbers in the
/// words after a file count as its lines; without, only `:N-M` written inside the code span.
fn spans_in(text: &str, free_numbers: bool) -> Vec<FileSpan> {
    let spans: Vec<(usize, usize, String, String)> = code_spans(text)
        .into_iter()
        .filter_map(|(start, end, inner)| {
            let (path, rest) = path_of(inner)?;
            Some((start, end, path, rest.to_string()))
        })
        .collect();
    let mut out: Vec<FileSpan> = Vec::new();
    for (i, (_, end, path, inside)) in spans.iter().enumerate() {
        let next = spans.get(i + 1).map_or(text.len(), |s| s.0);
        let mut lines = lines_in(inside);
        if lines.is_empty() && free_numbers {
            lines = lines_in(&text[*end..next]);
        }
        if lines.is_empty() {
            lines.push((0, 0));
        }
        for (a, b) in lines {
            let span = FileSpan::new(path, a, b);
            if !out.contains(&span) {
                out.push(span);
            }
        }
    }
    out
}

fn clean_cell(cell: &str) -> String {
    cell.trim().replace(['`', '*'], "")
}

/// The labels of a markdown catalog, in document order. An entry with a numbered heading is a
/// label even when it names no file (a missing control); it can match nothing. A table is read
/// only when it has a `File` column, and then each row is a label: the one table shape the
/// corpus declares a count for.
///
/// # Errors
/// Never in practice for markdown; the `Result` keeps the signature of the other parsers.
pub fn parse_catalog_markdown(src: &str) -> Result<Vec<Label>, ManifestError> {
    let mut labels: Vec<Label> = Vec::new();
    let mut entry: Option<Entry> = None;
    let mut heading = String::new();
    let mut in_fence = false;
    let mut in_location = false;
    let mut ordinal = 0;
    // Set while inside a table: whether its header has a `File` column.
    let mut table: Option<bool> = None;

    fn flush(entry: &mut Option<Entry>, labels: &mut Vec<Label>) {
        if let Some(e) = entry.take() {
            let locations = spans_in(&e.loc_text, true);
            if e.numbered || !locations.is_empty() {
                labels.push(Label {
                    id: e.id,
                    title: e.title,
                    category: e.category,
                    locations,
                });
            }
        }
    }

    for line in src.lines() {
        if line.trim_start().starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.starts_with('#') {
            flush(&mut entry, &mut labels);
            in_location = false;
            ordinal += 1;
            let text = trimmed.trim_start_matches('#');
            let (numbered, id, title) = split_heading(text, ordinal);
            heading.clone_from(&title);
            entry = Some(Entry {
                numbered,
                id,
                title,
                category: String::new(),
                loc_text: String::new(),
            });
            continue;
        }
        if trimmed.starts_with('|') {
            let cells: Vec<&str> = trimmed.trim_matches('|').split('|').collect();
            let Some(file_table) = table else {
                // The first row of a table is its header.
                table = Some(cells.iter().any(|c| c.trim().eq_ignore_ascii_case("file")));
                continue;
            };
            let separator = cells
                .iter()
                .all(|c| c.trim().chars().all(|ch| ch == '-' || ch == ':'));
            if file_table && !separator {
                ordinal += 1;
                let first = cells.first().map(|c| clean_cell(c)).unwrap_or_default();
                labels.push(Label {
                    id: format!("T{ordinal}"),
                    title: format!("{heading}: {first}"),
                    category: heading.clone(),
                    locations: spans_in(trimmed, false),
                });
            }
            continue;
        }
        table = None;
        let Some(e) = entry.as_mut() else { continue };
        if let Some(c) = category_of(line) {
            e.category = c;
        }
        if is_location_bullet(line) {
            in_location = true;
            e.loc_text.push_str(&line.replace("**", ""));
            e.loc_text.push('\n');
        } else if in_location && line.starts_with("  ") && !trimmed.is_empty() {
            e.loc_text.push_str(&line.replace("**", ""));
            e.loc_text.push('\n');
        } else {
            in_location = false;
        }
    }
    flush(&mut entry, &mut labels);
    Ok(labels)
}

/// The labels of a structured catalog: `{"vulnerabilities": [{"id", "title", "file", "line"}]}`.
///
/// # Errors
/// The text is not JSON of that shape.
pub fn parse_catalog_json(src: &str) -> Result<Vec<Label>, ManifestError> {
    let value: Value =
        serde_json::from_str(src).map_err(|e| ManifestError::Parse(format!("catalog: {e}")))?;
    let list = value
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .ok_or_else(|| ManifestError::Parse("catalog: no 'vulnerabilities' list".into()))?;
    list.iter()
        .enumerate()
        .map(|(i, v)| {
            let text = |k: &str| {
                v.get(k)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string()
            };
            let file = text("file");
            if file.is_empty() {
                return Err(ManifestError::Parse(format!(
                    "catalog entry {} has no file",
                    i + 1
                )));
            }
            let line = v
                .get("line")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .unwrap_or(0);
            let id = Some(text("id")).filter(|s| !s.is_empty());
            Ok(Label {
                id: id.unwrap_or_else(|| format!("L{}", i + 1)),
                title: text("title"),
                category: text("cwe"),
                locations: vec![FileSpan::new(&file, line, line)],
            })
        })
        .collect()
}
