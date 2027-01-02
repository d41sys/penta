//! SARIF 2.1.0 import and export for review findings.
//!
//! Import keeps what a finding needs to be reviewed again later: the region with its columns,
//! the first code flow as the trace, `partialFingerprints`, `suppressions`. It reads at most
//! [`MAX_SARIF_BYTES`] bytes and [`MAX_REVIEW_FINDINGS`] results, keeps at most
//! [`MAX_TRACE_STEPS`] trace steps and refuses a path that leaves the reviewed folder.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde_json::{Map, Value, json};

use super::{
    Engine, Level, MAX_REVIEW_FINDINGS, MAX_SARIF_BYTES, MAX_TRACE_STEPS, ReviewError,
    ReviewFinding, ScanReport, StepRole, Suppression, TraceStep, Triage, TriageState, rule_info,
};

/// The name the built-in engine gives itself as a SARIF tool.
const BUILTIN_TOOL: &str = "Penta code review";
/// The partial fingerprint key that carries a finding's own fingerprint through an export.
const OWN_FINGERPRINT: &str = "pentaFingerprint/v1";

#[derive(Debug, Clone, Default)]
pub struct SarifImport {
    /// The first run's tool name.
    pub tool: String,
    pub findings: Vec<ReviewFinding>,
    /// Results left out: no usable location, or marked `absent` by the report's baseline.
    pub left_out: usize,
}

fn bad(msg: impl Into<String>) -> ReviewError {
    ReviewError::Sarif(msg.into())
}

/// Reads a SARIF 2.1.0 report. Paths are made relative to `root` when it is given (an absolute
/// path or a `file:` address must lie inside it); any `..` is refused.
pub fn parse_sarif(text: &str, root: Option<&Path>) -> Result<SarifImport, ReviewError> {
    if text.len() > MAX_SARIF_BYTES {
        return Err(ReviewError::SarifTooLarge {
            limit: MAX_SARIF_BYTES,
        });
    }
    let doc: Value = serde_json::from_str(text).map_err(|e| bad(e.to_string()))?;
    match doc.get("version").and_then(Value::as_str) {
        Some("2.1.0") => {}
        Some(other) => return Err(bad(format!("version {other}; only 2.1.0 is read"))),
        None => return Err(bad("no version")),
    }
    let runs = doc
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("no runs"))?;
    let total: usize = runs
        .iter()
        .map(|r| {
            r.get("results")
                .and_then(Value::as_array)
                .map_or(0, Vec::len)
        })
        .sum();
    if total > MAX_REVIEW_FINDINGS {
        return Err(ReviewError::TooManyResults {
            found: total,
            limit: MAX_REVIEW_FINDINGS,
        });
    }
    let mut import = SarifImport::default();
    for (n, run) in runs.iter().enumerate() {
        let driver = run.pointer("/tool/driver");
        let tool = driver
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .ok_or_else(|| bad(format!("run {n} names no tool")))?
            .to_string();
        if n == 0 {
            import.tool.clone_from(&tool);
        }
        let rules: Vec<&Value> = driver
            .and_then(|d| d.get("rules"))
            .and_then(Value::as_array)
            .map(|a| a.iter().collect())
            .unwrap_or_default();
        for result in run
            .get("results")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            match read_result(result, &rules, &tool, root)? {
                Some(f) => import.findings.push(f),
                None => import.left_out += 1,
            }
        }
    }
    Ok(import)
}

fn cwe_of(tags: Option<&Value>) -> Option<String> {
    for tag in tags?.as_array()? {
        let tag = tag.as_str()?.to_ascii_lowercase();
        for (i, _) in tag.match_indices("cwe") {
            let digits: String = tag[i + 3..]
                .trim_start_matches(['-', '_', '/', ':'])
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            if !digits.is_empty() {
                return Some(format!("CWE-{digits}"));
            }
        }
    }
    None
}

fn read_result(
    result: &Value,
    rules: &[&Value],
    tool: &str,
    root: Option<&Path>,
) -> Result<Option<ReviewFinding>, ReviewError> {
    if result.get("baselineState").and_then(Value::as_str) == Some("absent") {
        return Ok(None);
    }
    let rule_index = result
        .get("ruleIndex")
        .and_then(Value::as_u64)
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| rules.get(i).copied());
    let rule_id = result
        .get("ruleId")
        .and_then(Value::as_str)
        .or_else(|| result.pointer("/rule/id").and_then(Value::as_str))
        .or_else(|| rule_index.and_then(|r| r.get("id")).and_then(Value::as_str))
        .unwrap_or("unknown")
        .to_string();
    let rule = rule_index.or_else(|| {
        rules
            .iter()
            .copied()
            .find(|r| r.get("id").and_then(Value::as_str) == Some(rule_id.as_str()))
    });
    let level = result
        .get("level")
        .and_then(Value::as_str)
        .or_else(|| {
            rule.and_then(|r| r.pointer("/defaultConfiguration/level"))
                .and_then(Value::as_str)
        })
        .and_then(Level::parse)
        .unwrap_or(Level::Warning);
    let cwe = cwe_of(result.pointer("/properties/tags"))
        .or_else(|| cwe_of(rule.and_then(|r| r.pointer("/properties/tags"))));
    let message = result
        .pointer("/message/text")
        .or_else(|| result.pointer("/message/markdown"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let Some(loc) = result
        .get("locations")
        .and_then(Value::as_array)
        .and_then(|l| l.first())
        .and_then(|l| l.get("physicalLocation"))
    else {
        return Ok(None);
    };
    let Some((file, line, col, end_line, end_col)) = read_region(loc, root)? else {
        return Ok(None);
    };
    let mut trace = Vec::new();
    let steps = result
        .pointer("/codeFlows/0/threadFlows/0/locations")
        .and_then(Value::as_array);
    if let Some(steps) = steps {
        for step in steps.iter().take(MAX_TRACE_STEPS) {
            let Some(sl) = step.pointer("/location/physicalLocation") else {
                continue;
            };
            let Some((f, l, c, _, _)) = read_region(sl, root)? else {
                continue;
            };
            trace.push(TraceStep {
                file: f,
                line: l,
                col: c,
                message: step
                    .pointer("/location/message/text")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                role: StepRole::Step,
            });
        }
        let n = trace.len();
        if n >= 1 {
            trace[0].role = StepRole::Source;
            trace[n - 1].role = StepRole::Sink;
            if n == 1 {
                trace[0].role = StepRole::Sink;
            }
        }
    }
    let mut partial: BTreeMap<String, String> = result
        .get("partialFingerprints")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let suppression = result
        .get("suppressions")
        .and_then(Value::as_array)
        .and_then(|s| s.first())
        .map(|s| Suppression {
            kind: s
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("external")
                .to_string(),
            status: s
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            justification: s
                .get("justification")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
        });
    // Neither our own fingerprint nor our engine marker is believed in a file that came from
    // outside: a report is a report of another tool, and its findings are told apart from the
    // built-in scan's by what they hash from, not by what they claim.
    partial.remove(OWN_FINGERPRINT);
    let (engine, tool_name) = (Engine::Sarif, tool.to_string());
    let fingerprint = {
        let mut h = blake3::Hasher::new();
        for p in [tool, rule_id.as_str(), file.as_str()] {
            h.update(p.as_bytes());
            h.update(&[0]);
        }
        if partial.is_empty() {
            h.update(format!("{line}:{col}:{message}").as_bytes());
        } else {
            for (k, v) in &partial {
                h.update(k.as_bytes());
                h.update(&[0]);
                h.update(v.as_bytes());
                h.update(&[0]);
            }
        }
        h.finalize().to_hex()[..32].to_string()
    };
    Ok(Some(ReviewFinding {
        fingerprint,
        rule_id,
        level,
        cwe,
        message,
        file,
        line,
        col,
        end_line,
        end_col,
        trace,
        engine,
        tool: tool_name,
        in_diff: false,
        partial_fingerprints: partial,
        group: None,
        suppression,
    }))
}

type Region = (String, u32, u32, u32, u32);

/// `None` for a location without a start line; an error for a path outside the folder.
fn read_region(loc: &Value, root: Option<&Path>) -> Result<Option<Region>, ReviewError> {
    let Some(uri) = loc.pointer("/artifactLocation/uri").and_then(Value::as_str) else {
        return Ok(None);
    };
    let Some(line) = loc.pointer("/region/startLine").and_then(Value::as_u64) else {
        return Ok(None);
    };
    let num = |p: &str, default: u64| {
        let n = loc
            .pointer(p)
            .and_then(Value::as_u64)
            .unwrap_or(default)
            .max(1);
        u32::try_from(n).unwrap_or(u32::MAX)
    };
    let line = u32::try_from(line.max(1)).unwrap_or(u32::MAX);
    let col = num("/region/startColumn", 1);
    let end_line = num("/region/endLine", u64::from(line)).max(line);
    let end_col = num("/region/endColumn", u64::from(col));
    Ok(Some((
        normalize_uri(uri, root)?,
        line,
        col,
        end_line,
        end_col,
    )))
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && let Some(h) = s.get(i + 1..i + 3)
            && let Ok(v) = u8::from_str_radix(h, 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn normalize_uri(uri: &str, root: Option<&Path>) -> Result<String, ReviewError> {
    let outside = || ReviewError::PathOutside(uri.chars().take(200).collect());
    let mut path = percent_decode(uri);
    if let Some(rest) = path.strip_prefix("file://") {
        path = rest
            .find('/')
            .map_or(String::new(), |i| rest[i..].to_string());
    }
    if path.contains('\0') || path.contains('\\') {
        return Err(outside());
    }
    if path.starts_with('/') {
        let root = root.ok_or_else(outside)?;
        let root = root.to_string_lossy().replace('\\', "/");
        let root = root.trim_end_matches('/');
        path = path
            .strip_prefix(root)
            .and_then(|r| r.strip_prefix('/'))
            .ok_or_else(outside)?
            .to_string();
    }
    let path = path.strip_prefix("./").unwrap_or(&path);
    if path.is_empty()
        || path
            .split('/')
            .any(|s| s == ".." || s.is_empty() || s == ".")
    {
        return Err(outside());
    }
    Ok(path.to_string())
}

/// A path as SARIF names it.
fn uri(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for byte in path.bytes() {
        if byte.is_ascii_alphanumeric() || b"/-._~@+,=".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// How a scan went: whether it read everything, and what it did not.
fn invocation(scan: &ScanReport) -> Value {
    let unread = scan.skipped.iter().filter(|s| s.missed).map(|s| {
        json!({
            "level": "warning",
            "message": { "text": format!("Not read: {}", s.reason) },
            "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": uri(&s.file), "uriBaseId": "%SRCROOT%" }
            } }],
        })
    });
    let cut = scan.cut.then(|| {
        json!({
            "level": "warning",
            "message": { "text": "There are more files than one review looks at." },
        })
    });
    json!({
        "executionSuccessful": !scan.incomplete,
        "toolExecutionNotifications": unread.chain(cut).collect::<Vec<_>>(),
    })
}

fn location(file: &str, line: u32, col: u32, end_line: u32, end_col: u32) -> Value {
    json!({
        "artifactLocation": { "uri": uri(file), "uriBaseId": "%SRCROOT%" },
        "region": {
            "startLine": line, "startColumn": col, "endLine": end_line, "endColumn": end_col
        }
    })
}

/// A SARIF 2.1.0 report of `findings`, one run per tool. A finding the reviewer dismissed is
/// written with an `external` suppression whose justification is the reason and note; one
/// confirmed carries `properties.pentaTriage`. With `scan`, the built-in tool's run says whether
/// everything was read.
#[must_use]
pub fn export_sarif(
    findings: &[ReviewFinding],
    triage: &HashMap<String, Triage>,
    scan: Option<&ScanReport>,
) -> String {
    let mut groups: Vec<(String, Vec<&ReviewFinding>)> = Vec::new();
    for f in findings {
        let tool = if f.engine == Engine::Builtin || f.tool.is_empty() {
            BUILTIN_TOOL.to_string()
        } else {
            f.tool.clone()
        };
        match groups.iter_mut().find(|(t, _)| *t == tool) {
            Some((_, v)) => v.push(f),
            None => groups.push((tool, vec![f])),
        }
    }
    // A report without a run names no tool, and then says nothing about what an earlier one told.
    if groups.is_empty() {
        groups.push((BUILTIN_TOOL.to_string(), Vec::new()));
    }
    let runs: Vec<Value> = groups
        .into_iter()
        .map(|(tool, fs)| {
            let mut rule_ids: Vec<&str> = Vec::new();
            for f in &fs {
                if !rule_ids.contains(&f.rule_id.as_str()) {
                    rule_ids.push(&f.rule_id);
                }
            }
            let rules: Vec<Value> = rule_ids
                .iter()
                .map(|id| {
                    let mut r = Map::new();
                    r.insert("id".into(), json!(id));
                    if let Some(info) = rule_info(id).filter(|_| tool == BUILTIN_TOOL) {
                        r.insert("name".into(), json!(info.title));
                        r.insert("shortDescription".into(), json!({ "text": info.title }));
                        r.insert("fullDescription".into(), json!({ "text": info.what }));
                        r.insert("help".into(), json!({ "text": info.limits }));
                        r.insert(
                            "defaultConfiguration".into(),
                            json!({ "level": info.level.as_str() }),
                        );
                        r.insert(
                            "properties".into(),
                            json!({ "tags": [format!("external/cwe/{}", info.cwe.to_ascii_lowercase())] }),
                        );
                    }
                    Value::Object(r)
                })
                .collect();
            let results: Vec<Value> = fs
                .iter()
                .map(|f| result_json(f, &rule_ids, triage.get(&f.fingerprint)))
                .collect();
            let mut run = json!({
                "tool": { "driver": {
                    "name": tool,
                    "informationUri": "https://github.com/d41sys/penta",
                    "rules": rules,
                } },
                "columnKind": "unicodeCodePoints",
                "results": results,
            });
            if let (Some(scan), true) = (scan, tool == BUILTIN_TOOL) {
                run["invocations"] = json!([invocation(scan)]);
            }
            run
        })
        .collect();
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

fn result_json(f: &ReviewFinding, rule_ids: &[&str], triage: Option<&Triage>) -> Value {
    let mut r = Map::new();
    r.insert("ruleId".into(), json!(f.rule_id));
    if let Some(i) = rule_ids.iter().position(|id| *id == f.rule_id) {
        r.insert("ruleIndex".into(), json!(i));
    }
    r.insert("level".into(), json!(f.level.as_str()));
    r.insert("message".into(), json!({ "text": f.message }));
    r.insert(
        "locations".into(),
        json!([{ "physicalLocation": location(&f.file, f.line, f.col, f.end_line, f.end_col) }]),
    );
    if !f.trace.is_empty() {
        let steps: Vec<Value> = f
            .trace
            .iter()
            .map(|s| {
                json!({ "location": {
                    "physicalLocation": location(&s.file, s.line, s.col, s.line, s.col),
                    "message": { "text": s.message },
                } })
            })
            .collect();
        r.insert(
            "codeFlows".into(),
            json!([{ "threadFlows": [{ "locations": steps }] }]),
        );
    }
    let mut partial: Map<String, Value> = f
        .partial_fingerprints
        .iter()
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    partial.insert(OWN_FINGERPRINT.into(), json!(f.fingerprint));
    r.insert("partialFingerprints".into(), Value::Object(partial));
    let dismissed = triage.filter(|t| t.state == TriageState::Dismissed);
    if let Some(t) = dismissed {
        let why = t.reason.map_or("Dismissed", super::DismissReason::label);
        let justification = if t.note.is_empty() {
            why.to_string()
        } else {
            format!("{why}: {}", t.note)
        };
        r.insert(
            "suppressions".into(),
            json!([{ "kind": "external", "status": "accepted", "justification": justification }]),
        );
    } else if let Some(s) = &f.suppression {
        let mut o = Map::new();
        o.insert("kind".into(), json!(s.kind));
        if !s.status.is_empty() {
            o.insert("status".into(), json!(s.status));
        }
        o.insert("justification".into(), json!(s.justification));
        r.insert("suppressions".into(), json!([Value::Object(o)]));
    }
    let mut props = Map::new();
    if let Some(cwe) = &f.cwe {
        props.insert(
            "tags".into(),
            json!([format!("external/cwe/{}", cwe.to_ascii_lowercase())]),
        );
    }
    props.insert(
        "pentaEngine".into(),
        json!(match f.engine {
            Engine::Builtin => "builtin",
            Engine::Opengrep => "opengrep",
            Engine::Sarif => "sarif",
            Engine::Agent => "agent",
        }),
    );
    if triage.is_some_and(|t| t.state == TriageState::Confirmed) {
        props.insert("pentaTriage".into(), json!("confirmed"));
    }
    r.insert("properties".into(), Value::Object(props));
    Value::Object(r)
}
