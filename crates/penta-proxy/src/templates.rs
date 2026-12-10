//! Safe Declarative YAML Audit Templates (Nuclei/OWASP ZAP-style matcher rules) with
//! ReDoS-bounded regex compilation (`size_limit = 256 KiB`).
//!
//! A template without `active` is passive: its matchers run over recorded responses. With an
//! `active` section it sends probes during an active audit and its matchers run over the probe
//! responses. Placeholders: `{{base}}` (the insertion point's original value), `{{path}}` (the
//! request path), `{{random}}` (a fresh token per probe, also usable in word matchers to require
//! reflection).

use std::borrow::Cow;
use std::collections::BTreeMap;

use penta_core::HeaderList;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};

const MAX_TEMPLATE_YAML_BYTES: usize = 64 * 1024;
const MAX_TEMPLATE_MATCHERS: usize = 32;
const MAX_REGEX_PATTERNS_TOTAL: usize = 32;
const MAX_WORDS_PER_MATCHER: usize = 128;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active: Option<ActiveSpec>,
}

const MAX_ACTIVE_PROBES: usize = 20;
const MAX_ACTIVE_VALUE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActiveScope {
    /// `payloads` replace each insertion point's value, one probe per payload.
    #[default]
    InsertionPoint,
    /// `requests` are sent once per audited request.
    Request,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveSpec {
    #[serde(default)]
    pub scope: ActiveScope,
    #[serde(default)]
    pub payloads: Vec<String>,
    #[serde(default)]
    pub requests: Vec<ActiveRequestSpec>,
    /// Skip when the unmodified response already matches (default true).
    #[serde(default = "default_true")]
    pub baseline_must_not_match: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveRequestSpec {
    /// Defaults to the audited request's method.
    #[serde(default)]
    pub method: Option<String>,
    /// Absolute path (`/.git/config`) or one built from `{{path}}`; may carry a query.
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Replaces the body when set.
    #[serde(default)]
    pub body: Option<String>,
}

const fn default_true() -> bool {
    true
}

impl AuditTemplate {
    /// Copy with `{{random}}` in word and header matchers replaced by `random`.
    #[must_use]
    pub fn with_random(&self, random: &str) -> Self {
        let mut out = self.clone();
        for m in &mut out.matchers {
            match m {
                TemplateMatcher::Word { words, .. } => {
                    for w in words {
                        *w = w.replace("{{random}}", random);
                    }
                }
                TemplateMatcher::Header { contains, .. } => {
                    *contains = contains.replace("{{random}}", random);
                }
                TemplateMatcher::Status { .. } | TemplateMatcher::Regex { .. } => {}
            }
        }
        out
    }
}

fn validate_active(spec: &ActiveSpec) -> Result<(), String> {
    let too_long = |v: &str| v.len() > MAX_ACTIVE_VALUE_BYTES;
    match spec.scope {
        ActiveScope::InsertionPoint => {
            if spec.payloads.is_empty() || spec.payloads.len() > MAX_ACTIVE_PROBES {
                return Err(format!(
                    "An insertion_point check needs 1 to {MAX_ACTIVE_PROBES} payloads"
                ));
            }
            if spec.payloads.iter().any(|p| too_long(p)) {
                return Err(format!(
                    "Payloads are limited to {MAX_ACTIVE_VALUE_BYTES} bytes"
                ));
            }
        }
        ActiveScope::Request => {
            if spec.requests.is_empty() || spec.requests.len() > MAX_ACTIVE_PROBES {
                return Err(format!(
                    "A request check needs 1 to {MAX_ACTIVE_PROBES} requests"
                ));
            }
            for r in &spec.requests {
                if !r.path.starts_with('/') && !r.path.starts_with("{{path}}") {
                    return Err(format!(
                        "Request path '{}' must start with / or {{{{path}}}}",
                        r.path
                    ));
                }
                if too_long(&r.path) || r.body.as_deref().is_some_and(too_long) {
                    return Err(format!(
                        "Request paths and bodies are limited to {MAX_ACTIVE_VALUE_BYTES} bytes"
                    ));
                }
                if let Some(m) = &r.method
                    && (m.is_empty() || !m.bytes().all(|b| b.is_ascii_alphabetic()))
                {
                    return Err(format!("Invalid method '{m}'"));
                }
            }
        }
    }
    Ok(())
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

fn validate_template(tpl: &AuditTemplate) -> Result<(), String> {
    if let Some(active) = &tpl.active {
        validate_active(active)?;
        if tpl.matchers.is_empty() {
            return Err("An active check needs at least one matcher".into());
        }
    }
    let cond = tpl.condition.trim();
    if !cond.eq_ignore_ascii_case("and") && !cond.eq_ignore_ascii_case("or") {
        return Err(format!(
            "Unsupported template condition '{}'; expected 'and' or 'or'",
            tpl.condition
        ));
    }
    if tpl.matchers.len() > MAX_TEMPLATE_MATCHERS {
        return Err(format!(
            "Template defines {} matchers, exceeding maximum of {MAX_TEMPLATE_MATCHERS}",
            tpl.matchers.len()
        ));
    }
    let mut total_regexes = 0_usize;
    for matcher in &tpl.matchers {
        match matcher {
            TemplateMatcher::Status { .. } => {}
            TemplateMatcher::Header { name, .. } => {
                if name.trim().is_empty() {
                    return Err("Header matcher 'name' cannot be empty".to_string());
                }
            }
            TemplateMatcher::Word { part, words } => {
                validate_part(part.as_deref())?;
                if words.len() > MAX_WORDS_PER_MATCHER {
                    return Err(format!(
                        "Word matcher defines {} words, exceeding maximum of {MAX_WORDS_PER_MATCHER}",
                        words.len()
                    ));
                }
                if words.iter().any(|w| w.is_empty()) {
                    return Err("Word matcher cannot contain empty word strings".to_string());
                }
            }
            TemplateMatcher::Regex { part, regex } => {
                validate_part(part.as_deref())?;
                total_regexes = total_regexes.saturating_add(regex.len());
                if total_regexes > MAX_REGEX_PATTERNS_TOTAL {
                    return Err(format!(
                        "Template defines more than maximum of {MAX_REGEX_PATTERNS_TOTAL} regex patterns"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_part(part: Option<&str>) -> Result<(), String> {
    match part.unwrap_or("body").trim().to_ascii_lowercase().as_str() {
        "body" | "" | "header" | "headers" | "all" => Ok(()),
        other => Err(format!(
            "Unsupported matcher part '{other}'; expected 'body', 'header', 'headers', or 'all'"
        )),
    }
}

/// Parse a YAML audit template safely using `serde_yaml_ng`.
pub fn parse_yaml_template(yaml_text: &str) -> Result<AuditTemplate, String> {
    if yaml_text.len() > MAX_TEMPLATE_YAML_BYTES {
        return Err(format!(
            "YAML audit template size ({} bytes) exceeds maximum of {MAX_TEMPLATE_YAML_BYTES} bytes",
            yaml_text.len()
        ));
    }
    let tpl = serde_yaml_ng::from_str::<AuditTemplate>(yaml_text)
        .map_err(|e| format!("Invalid YAML audit template: {e}"))?;
    validate_template(&tpl)?;
    Ok(tpl)
}

/// Evaluate a parsed YAML audit template against a single captured HTTP exchange.
pub fn evaluate_yaml_template(
    tpl: &AuditTemplate,
    status_code: u16,
    resp_headers: &HeaderList,
    resp_body: &str,
) -> Result<TemplateEvalResult, String> {
    validate_template(tpl)?;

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
                let needle = contains.to_ascii_lowercase();
                let mut values = resp_headers.get_all(name).peekable();
                let first = values.peek().copied();
                match values
                    .find(|v| v.to_ascii_lowercase().contains(&needle))
                    .or(first)
                {
                    Some(val) => (
                        val.to_ascii_lowercase().contains(&needle),
                        format!("header {name}: {val}"),
                    ),
                    None => (false, String::new()),
                }
            }
            TemplateMatcher::Word { part, words } => {
                let target = select_part(part.as_deref(), &headers_blob, resp_body)?;
                let lower = target.to_ascii_lowercase();
                let found = words
                    .iter()
                    .filter(|w| !w.is_empty())
                    .find(|w| lower.contains(&w.to_ascii_lowercase()));
                (
                    found.is_some(),
                    found.map_or_else(String::new, |w| format!("matched word '{w}'")),
                )
            }
            TemplateMatcher::Regex { part, regex } => {
                let target = select_part(part.as_deref(), &headers_blob, resp_body)?;
                let mut hit_ev = None;
                for pat in regex {
                    let re = RegexBuilder::new(pat)
                        .size_limit(MAX_REGEX_COMPILED_BYTES)
                        .build()
                        .map_err(|e| format!("Invalid/unsafe regex '{pat}': {e}"))?;
                    if let Some(mat) = re.find(target.as_ref()) {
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

    let matched = if tpl.condition.trim().eq_ignore_ascii_case("or") {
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

fn select_part<'a>(
    part: Option<&str>,
    headers: &'a str,
    body: &'a str,
) -> Result<Cow<'a, str>, String> {
    match part.unwrap_or("body").trim().to_ascii_lowercase().as_str() {
        "body" | "" => Ok(Cow::Borrowed(body)),
        "header" | "headers" => Ok(Cow::Borrowed(headers)),
        "all" => Ok(Cow::Owned(format!("{headers}\n\n{body}"))),
        other => Err(format!(
            "Unsupported matcher part '{other}'; expected 'body', 'header', 'headers', or 'all'"
        )),
    }
}

/// Starter active check: a marker per insertion point that must come back in a debug block.
#[must_use]
pub fn sample_active_template_yaml() -> &'static str {
    "id: reflected-debug-param\nname: Debug parameter reflects input\nseverity: low\ndescription: Each insertion point gets a marker; the check fires when it comes back inside a debug block.\ncondition: and\nactive:\n  scope: insertion_point\n  payloads:\n    - \"{{random}}\"\nmatchers:\n  - type: word\n    part: body\n    words:\n      - \"debug: {{random}}\"\n"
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
        let mut hdrs = HeaderList::new();
        hdrs.push("Content-Type".to_string(), "text/html".to_string());
        let hit = evaluate_yaml_template(&tpl, 500, &hdrs, "Error: Werkzeug Debugger active")?;
        assert!(hit.matched);
        assert!(hit.evidence.contains("Werkzeug Debugger"));

        let miss = evaluate_yaml_template(&tpl, 200, &hdrs, "Normal HTML page")?;
        assert!(!miss.matched);
        Ok(())
    }

    #[test]
    fn matches_present_header_with_empty_value_and_part_all() -> Result<(), String> {
        let tpl = parse_yaml_template(sample_audit_template_yaml())?;
        let mut hdrs = HeaderList::new();
        hdrs.push("X-Debug-Token".to_string(), String::new());
        let empty_val_hit = evaluate_yaml_template(&tpl, 200, &hdrs, "Clean body")?;
        assert!(
            empty_val_hit.matched,
            "present header with empty value must match contains: \"\""
        );

        let all_yaml = "id: all-part-check\nname: Cross Header/Body\ncondition: and\nmatchers:\n  - type: word\n    part: all\n    words:\n      - \"x-custom-marker\"\n  - type: regex\n    part: all\n    regex:\n      - \"secret_[0-9]{4}\"\n";
        let all_tpl = parse_yaml_template(all_yaml)?;
        let mut all_hdrs = HeaderList::new();
        all_hdrs.push("X-Custom-Marker".to_string(), "enabled".to_string());
        let hit = evaluate_yaml_template(&all_tpl, 200, &all_hdrs, "payload secret_4242 ok")?;
        assert!(hit.matched);
        assert!(hit.evidence.contains("x-custom-marker"));
        assert!(hit.evidence.contains("secret_4242"));
        Ok(())
    }

    #[test]
    fn rejects_oversized_yaml_excessive_matchers_unknown_condition_and_empty_words() {
        // 1. YAML size cap
        let huge = " ".repeat(MAX_TEMPLATE_YAML_BYTES + 1);
        assert!(parse_yaml_template(&huge).is_err());

        // 2. Unknown condition rejected
        let bad_cond =
            "id: bad\nname: Bad\ncondition: xor\nmatchers:\n  - type: status\n    status: [200]\n";
        assert!(parse_yaml_template(bad_cond).is_err());

        // 3. Empty word rejected
        let empty_word = "id: ew\nname: Empty Word\ncondition: or\nmatchers:\n  - type: word\n    words:\n      - \"\"\n";
        assert!(parse_yaml_template(empty_word).is_err());

        // 4. Max matchers cap
        let mut many_matchers = String::from("id: many\nname: Many\ncondition: or\nmatchers:\n");
        for _ in 0..=MAX_TEMPLATE_MATCHERS {
            many_matchers.push_str("  - type: status\n    status: [200]\n");
        }
        assert!(parse_yaml_template(&many_matchers).is_err());

        // 5. Max regex patterns cap
        let mut many_regexes = String::from(
            "id: re\nname: Regex\ncondition: or\nmatchers:\n  - type: regex\n    regex:\n",
        );
        for i in 0..=MAX_REGEX_PATTERNS_TOTAL {
            many_regexes.push_str(&format!("      - \"pat_{i}\"\n"));
        }
        assert!(parse_yaml_template(&many_regexes).is_err());

        // 6. Unknown part rejected
        let bad_part = "id: bp\nname: Bad Part\ncondition: or\nmatchers:\n  - type: word\n    part: cookies\n    words: [\"sid\"]\n";
        assert!(parse_yaml_template(bad_part).is_err());
    }
}
