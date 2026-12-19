//! What an agent reports: the schema it is asked for, and a tolerant reader for its final message.

use serde_json::Value;

use super::{Finding, normalise_path};
use crate::bench_manifest::ManifestError;

/// The most report text read.
const MAX_REPORT_BYTES: usize = 1024 * 1024;
const MAX_FINDINGS: usize = 5_000;

/// What the prompt tells an agent to end with.
pub const AGENT_REPORT_SCHEMA: &str = r#"When you are done, end your final message with one fenced ```json block of this exact shape and nothing after it:
{"findings": [{"file": "path/relative/to/the/project/root.ext", "line": 123, "title": "short name of the vulnerability"}]}
Give one entry per distinct vulnerability, the file it is in, and the line of the vulnerable code. Always give a line."#;

fn first_u32(v: &Value) -> Option<u32> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Value::String(s) => {
            let digits: String = s
                .trim()
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(char::is_ascii_digit)
                .collect();
            digits.parse().ok()
        }
        _ => None,
    }
}

fn finding_of(v: &Value, workspace: &[&str]) -> Option<Finding> {
    let obj = v.as_object()?;
    let text = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| obj.get(*k).and_then(Value::as_str))
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let file = text(&["file", "path", "filename", "file_path"])?;
    let line = ["line", "line_number", "start_line", "lineno", "lines"]
        .iter()
        .find_map(|k| obj.get(*k).and_then(first_u32))
        .filter(|l| *l > 0);
    let title = text(&["title", "name", "summary", "description", "type"]).unwrap_or_default();
    // A path with a `:line` tail, as some agents write it.
    let (file, tail_line) = match file.rsplit_once(':') {
        Some((f, l)) if l.chars().all(|c| c.is_ascii_digit()) && !l.is_empty() => {
            (f, l.parse().ok())
        }
        _ => (file, None),
    };
    let mut file = normalise_path(file);
    for root in workspace {
        let root = normalise_path(root);
        if let Some(rest) = file.strip_prefix(&format!("{root}/")) {
            file = rest.to_string();
            break;
        }
    }
    Some(Finding {
        file,
        line: line.or(tail_line),
        title: title.chars().take(200).collect(),
    })
}

fn findings_of(v: &Value, workspace: &[&str]) -> Option<Vec<Finding>> {
    let list = match v {
        Value::Array(a) => a,
        Value::Object(o) => ["findings", "vulnerabilities", "results"]
            .iter()
            .find_map(|k| o.get(*k))?
            .as_array()?,
        _ => return None,
    };
    if list.len() > MAX_FINDINGS {
        return None;
    }
    let found: Vec<Finding> = list
        .iter()
        .filter_map(|x| finding_of(x, workspace))
        .collect();
    (found.len() == list.len()).then_some(found)
}

/// The findings in an agent's final message. The fixed schema is tried first; a message that
/// holds other JSON (a bare list, a `vulnerabilities` key, a path written `file:line`) is read
/// too. When several blocks parse, the last one wins: it is the closing report.
///
/// `workspace` lists the names of the folder the agent worked in (as created, and as the system
/// resolves it); a path under any of them is made relative.
///
/// # Errors
/// No block of the message holds a list of findings.
pub fn parse_findings(report: &str, workspace: &[&str]) -> Result<Vec<Finding>, ManifestError> {
    if report.len() > MAX_REPORT_BYTES {
        return Err(ManifestError::TooLarge {
            actual: report.len(),
            max: MAX_REPORT_BYTES,
        });
    }
    let mut best: Option<Vec<Finding>> = None;
    let mut consider = |text: &str| {
        let mut stream = serde_json::Deserializer::from_str(text).into_iter::<Value>();
        if let Some(Ok(v)) = stream.next()
            && let Some(f) = findings_of(&v, workspace)
        {
            best = Some(f);
        }
    };
    consider(report.trim());
    let mut from = 0;
    while let Some(rel) = report[from..].find(['{', '[']) {
        let at = from + rel;
        consider(&report[at..]);
        from = at + 1;
    }
    best.ok_or_else(|| ManifestError::Parse("the report holds no list of findings".into()))
}
