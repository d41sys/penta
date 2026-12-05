//! Safe Declarative YAML Audit Templates (Nuclei/OWASP ZAP-style passive matcher rules)
//! with ReDoS-bounded regex compilation (`size_limit = 256 KiB`).

use std::collections::BTreeMap;

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

const MAX_REGEX_COMPILED_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTemplate {
    pub id: String,
    pub name: String,
    #[serde(default = "default_medium")]
    pub severity: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_and")]
    pub condition: String,
    pub matchers: Vec<TemplateMatcher>,
}

fn default_medium() -> String {
    "medium".to_string()
}

fn default_and() -> String {
    "and".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TemplateMatcher {
    Status {
        status: Vec<u16>,
    },
    Header {
        name: String,
        contains: String,
    },
    Word {
        part: Option<String>,
        words: Vec<String>,
    },
    Regex {
        part: Option<String>,
        regex: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TemplateEvalResult {
    pub template_id: String,
    pub name: String,
    pub severity: String,
    pub matched: bool,
    pub evidence: String,
}

/// Parse a YAML audit template safely using `serde_yaml_ng`.
pub fn parse_yaml_template(yaml_text: &str) -> Result<AuditTemplate, String> {
    serde_yaml_ng::from_str::<AuditTemplate>(yaml_text)
        .map_err(|e| format!("Invalid YAML audit template: {e}"))
}

/// Evaluate a parsed YAML audit template against a single captured HTTP exchange.
pub fn evaluate_yaml_template(
    tpl: &AuditTemplate,
    status_code: u16,
    resp_headers: &BTreeMap<String, String>,
    resp_body: &str,
) -> Result<TemplateEvalResult, String> {
    if tpl.matchers.is_empty() {
        return Ok(TemplateEvalResult {
            template_id: tpl.id.clone(),
            name: tpl.name.clone(),
            severity: tpl.severity.clone(),
            matched: false,
            evidence: "No matchers defined".to_string(),
        });
    }

    let headers_blob: String = resp_headers
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect::<Vec<_>>()
        .join("\n");

    let mut results = Vec::with_capacity(tpl.matchers.len());
    let mut evidences = Vec::new();

    for m in &tpl.matchers {
        let (ok, ev) = match m {
            TemplateMatcher::Status { status } => {
                let hit = status.contains(&status_code);
                (hit, format!("status={status_code}"))
            }
            TemplateMatcher::Header { name, contains } => {
                let val = resp_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let hit = !val.is_empty()
                    && val
                        .to_ascii_lowercase()
                        .contains(&contains.to_ascii_lowercase());
                (hit, format!("header {name}: {val}"))
            }
            TemplateMatcher::Word { part, words } => {
                let target = select_part(part.as_deref(), &headers_blob, resp_body);
                let lower = target.to_ascii_lowercase();
                let found = words
                    .iter()
                    .find(|w| lower.contains(&w.to_ascii_lowercase()));
                (
                    found.is_some(),
                    found.map_or_else(String::new, |w| format!("matched word '{w}'")),
                )
            }
            TemplateMatcher::Regex { part, regex } => {
                let target = select_part(part.as_deref(), &headers_blob, resp_body);
                let mut hit_ev = None;
                for pat in regex {
                    let re = RegexBuilder::new(pat)
                        .size_limit(MAX_REGEX_COMPILED_BYTES)
                        .build()
                        .map_err(|e| format!("Invalid/unsafe regex '{pat}': {e}"))?;
                    if let Some(mat) = re.find(target) {
                        hit_ev = Some(format!(
                            "matched regex '{pat}' -> '{}'",
                            mat.as_str().chars().take(80).collect::<String>()
                        ));
                        break;
                    }
                }
                (hit_ev.is_some(), hit_ev.unwrap_or_default())
            }
        };
        if ok && !ev.is_empty() {
            evidences.push(ev);
        }
        results.push(ok);
    }

    let matched = if tpl.condition.eq_ignore_ascii_case("or") {
        results.iter().any(|&x| x)
    } else {
        results.iter().all(|&x| x)
    };

    Ok(TemplateEvalResult {
        template_id: tpl.id.clone(),
        name: tpl.name.clone(),
        severity: tpl.severity.clone(),
        matched,
        evidence: if matched {
            evidences.join("; ")
        } else {
            "Template did not match exchange.".to_string()
        },
    })
}

fn select_part<'a>(part: Option<&str>, headers: &'a str, body: &'a str) -> &'a str {
    match part.unwrap_or("body").to_ascii_lowercase().as_str() {
        "header" | "headers" => headers,
        _ => body,
    }
}

/// Built-in starter YAML template for operator customization.
#[must_use]
pub fn sample_audit_template_yaml() -> &'static str {
    "id: exposed-debug-banner\nname: Debug Mode / Stack Trace Indicator\nseverity: medium\ndescription: Detects common framework debug headers or diagnostic error signatures.\ncondition: or\nmatchers:\n  - type: header\n    name: X-Debug-Token\n    contains: \"\"\n  - type: word\n    part: body\n    words:\n      - \"DJANGO_SETTINGS_MODULE\"\n      - \"Werkzeug Debugger\"\n      - \"X-Amz-Security-Token\"\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_evaluates_yaml_audit_template() -> Result<(), String> {
        let tpl = parse_yaml_template(sample_audit_template_yaml())?;
        let mut hdrs = BTreeMap::new();
        hdrs.insert("Content-Type".to_string(), "text/html".to_string());
        let hit = evaluate_yaml_template(&tpl, 500, &hdrs, "Error: Werkzeug Debugger active")?;
        assert!(hit.matched);
        assert!(hit.evidence.contains("Werkzeug Debugger"));

        let miss = evaluate_yaml_template(&tpl, 200, &hdrs, "Normal HTML page")?;
        assert!(!miss.matched);
        Ok(())
    }
}
