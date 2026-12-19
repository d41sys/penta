//! A variant rule, run against the code it came from before anyone trusts it.
//!
//! The rule is generated from a root cause's sink ([`crate::variant`]); this module runs it on
//! the vulnerable tree and on the fixed tree. A rule that fires on the original sink and fires
//! less on the fix is `Anchored`; one that does not fire on the original sink `Misses`; one that
//! fires as often on the fix as before cannot tell fixed from vulnerable and is `OverBroad`.
//! Other places it fires are `candidates` for a person to look at, never findings.

use std::path::{Path, PathBuf};

use domain::code_review::ConfinedRepo;
use domain::review::rootcause::RootCause;
use policy::sandbox::{SandboxProfile, run_sandboxed_command};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::variant::{
    OpengrepVariantRule, VariantError, VariantFindingInput, build_opengrep_cli_args,
    generate_opengrep_variant_rule,
};

const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_FILES: usize = 20_000;
const MAX_HITS: usize = 500;
/// A hit this close to the seed line (same file) is the seed site.
const SEED_SLACK_LINES: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    pub file: String,
    pub line: u32,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleVerdict {
    Anchored,
    Misses,
    OverBroad,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariantRunReport {
    /// Which engine ran the rule: `opengrep` or the built-in `line-regex approximation`.
    pub engine: String,
    pub rule_id: String,
    pub verdict: RuleVerdict,
    pub seed_file: String,
    pub seed_line: u32,
    pub hits_vulnerable: Vec<RuleHit>,
    pub hits_fixed: Vec<RuleHit>,
    /// Hits on the vulnerable tree away from the seed: leads, not findings.
    pub candidates: Vec<RuleHit>,
    pub note: String,
}

/// What runs a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleEngine {
    Opengrep(PathBuf),
    /// The built-in matcher: each pattern of the rule turned into a one-line regular expression.
    Local,
}

impl RuleEngine {
    /// `opengrep`, then `semgrep`, found on `PATH`; otherwise the local matcher.
    #[must_use]
    pub fn detect() -> Self {
        let path = std::env::var_os("PATH").unwrap_or_default();
        for name in ["opengrep", "semgrep"] {
            for dir in std::env::split_paths(&path) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Self::Opengrep(candidate);
                }
            }
        }
        Self::Local
    }

    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Opengrep(p) => format!("opengrep ({})", p.display()),
            Self::Local => "line-regex approximation".to_string(),
        }
    }
}

/// The variant input for the sink a root cause found: the line is read from `repo`.
pub fn input_from_root_cause(
    rc: &RootCause,
    repo: &ConfinedRepo,
    finding_id: &str,
    title: &str,
    severity: &str,
) -> Result<VariantFindingInput, VariantError> {
    let sink = rc
        .sink
        .as_ref()
        .ok_or_else(|| VariantError::InvalidInput("the root cause names no sink".into()))?;
    let text = repo.read_file_to_string_with_limit(&sink.file, MAX_FILE_BYTES)?;
    let snippet = text
        .lines()
        .nth(sink.line.saturating_sub(1) as usize)
        .ok_or_else(|| {
            VariantError::InvalidInput(format!("{}:{} is past the end", sink.file, sink.line))
        })?
        .trim()
        .to_string();
    Ok(VariantFindingInput {
        finding_id: finding_id.to_string(),
        title: title.to_string(),
        severity: severity.to_string(),
        vuln_class: rc.cwe.clone().unwrap_or_default(),
        file_path: sink.file.clone(),
        line: sink.line,
        sink_snippet: snippet,
        language_hint: None,
        sink_kind: None,
    })
}

/// One pattern of a rule as a regular expression over a single line: `$NAME` is one
/// expression (no top-level comma), `...` is anything.
fn pattern_regex(pattern: &str) -> Option<Regex> {
    let mut out = String::new();
    let mut literal = String::new();
    let flush = |literal: &mut String, out: &mut String| {
        if !literal.is_empty() {
            out.push_str(&regex::escape(literal));
            literal.clear();
        }
    };
    let chars: Vec<char> = pattern.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '$'
            && chars
                .get(i + 1)
                .is_some_and(|n| n.is_ascii_uppercase() || *n == '_')
        {
            flush(&mut literal, &mut out);
            i += 1;
            while chars
                .get(i)
                .is_some_and(|n| n.is_ascii_uppercase() || n.is_ascii_digit() || *n == '_')
            {
                i += 1;
            }
            out.push_str(r"[^,\n]+?");
        } else if c == '.' && chars.get(i + 1) == Some(&'.') && chars.get(i + 2) == Some(&'.') {
            flush(&mut literal, &mut out);
            out.push_str(r"[^\n]*?");
            i += 3;
        } else if c.is_whitespace() {
            flush(&mut literal, &mut out);
            out.push_str(r"\s*");
            i += 1;
        } else {
            literal.push(c);
            i += 1;
        }
    }
    flush(&mut literal, &mut out);
    Regex::new(&out).ok()
}

fn rule_patterns(rule: &OpengrepVariantRule) -> Vec<String> {
    let spec = &rule.spec.rules[0];
    spec.pattern
        .iter()
        .cloned()
        .chain(
            spec.pattern_either
                .iter()
                .flatten()
                .map(|c| c.pattern.clone()),
        )
        .collect()
}

fn extension_ok(file: &str, languages: &[String]) -> bool {
    let ext = file.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    languages.iter().any(|l| match l.as_str() {
        "javascript" | "typescript" => {
            matches!(ext.as_str(), "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx")
        }
        "python" => ext == "py",
        "rust" => ext == "rs",
        "go" => ext == "go",
        "java" => ext == "java",
        "kotlin" => ext == "kt",
        _ => true,
    })
}

fn run_local(rule: &OpengrepVariantRule, tree: &Path) -> Result<Vec<RuleHit>, VariantError> {
    let regexes: Vec<Regex> = rule_patterns(rule)
        .iter()
        .filter_map(|p| pattern_regex(p))
        .collect();
    let repo = ConfinedRepo::open(tree)?;
    let mut hits = Vec::new();
    for file in repo.list_files(MAX_FILES)? {
        if !extension_ok(&file, &rule.languages) {
            continue;
        }
        let Ok(text) = repo.read_file_to_string_with_limit(&file, MAX_FILE_BYTES) else {
            continue;
        };
        for (n, line) in text.lines().enumerate() {
            if regexes.iter().any(|r| r.is_match(line)) && hits.len() < MAX_HITS {
                hits.push(RuleHit {
                    file: file.clone(),
                    line: u32::try_from(n + 1).unwrap_or(u32::MAX),
                    text: line.trim().chars().take(160).collect(),
                });
            }
        }
    }
    Ok(hits)
}

async fn run_opengrep(
    program: &Path,
    rule: &OpengrepVariantRule,
    tree: &Path,
    scratch: &Path,
    workspace_root: &Path,
) -> Result<Vec<RuleHit>, VariantError> {
    std::fs::create_dir_all(scratch).map_err(|e| VariantError::InvalidInput(e.to_string()))?;
    let rule_file = scratch.join("rule.yaml");
    std::fs::write(&rule_file, rule.yaml.as_bytes())
        .map_err(|e| VariantError::InvalidInput(e.to_string()))?;
    let args = build_opengrep_cli_args(&rule_file, tree)?;
    // The workspace and Penta's home are hidden; the tree being scanned and the rule's own
    // folder stay readable.
    let (deny_read, mut allow_read) = agent::repro::read_rules(workspace_root, scratch);
    allow_read.push(tree.to_path_buf());
    let profile = SandboxProfile {
        working_dir: tree.to_path_buf(),
        allow_network: false,
        use_os_sandbox: true,
        proxy_url: None,
        timeout_secs: 120,
        max_output_bytes: 8 * 1024 * 1024,
        env_allowlist: [(
            "PATH".to_string(),
            "/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin".to_string(),
        )]
        .into_iter()
        .collect(),
        proxy_only: false,
        deny_read,
        allow_read,
        egress: None,
        local_ports: Vec::new(),
    };
    let out = run_sandboxed_command(&program.display().to_string(), &args, &profile)
        .await
        .map_err(|e| VariantError::InvalidInput(e.to_string()))?;
    let json: serde_json::Value = serde_json::from_str(&out.stdout)
        .map_err(|e| VariantError::InvalidInput(format!("opengrep output: {e}")))?;
    let root = std::fs::canonicalize(tree).unwrap_or_else(|_| tree.to_path_buf());
    Ok(json["results"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            let path = r["path"].as_str()?;
            let abs = std::fs::canonicalize(path).unwrap_or_else(|_| PathBuf::from(path));
            let rel = abs
                .strip_prefix(&root)
                .unwrap_or(&abs)
                .to_string_lossy()
                .replace('\\', "/");
            Some(RuleHit {
                file: rel,
                line: u32::try_from(r["start"]["line"].as_u64()?).ok()?,
                text: r["extra"]["lines"]
                    .as_str()
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(160)
                    .collect(),
            })
        })
        .take(MAX_HITS)
        .collect())
}

async fn run_rule(
    engine: &RuleEngine,
    rule: &OpengrepVariantRule,
    tree: &Path,
    scratch: &Path,
    workspace_root: &Path,
) -> Result<Vec<RuleHit>, VariantError> {
    match engine {
        RuleEngine::Local => run_local(rule, tree),
        RuleEngine::Opengrep(p) => run_opengrep(p, rule, tree, scratch, workspace_root).await,
    }
}

/// Generate the variant rule for `input` and judge it against the vulnerable and the fixed tree.
pub async fn validate_variant_rule(
    engine: &RuleEngine,
    input: &VariantFindingInput,
    vulnerable: &Path,
    fixed: &Path,
    scratch: &Path,
    workspace_root: &Path,
) -> Result<(OpengrepVariantRule, VariantRunReport), VariantError> {
    let rule = generate_opengrep_variant_rule(input)?;
    let hits_vulnerable = run_rule(
        engine,
        &rule,
        vulnerable,
        &scratch.join("vulnerable"),
        workspace_root,
    )
    .await?;
    let hits_fixed = run_rule(engine, &rule, fixed, &scratch.join("fixed"), workspace_root).await?;
    let at_seed =
        |h: &RuleHit| h.file == input.file_path && h.line.abs_diff(input.line) <= SEED_SLACK_LINES;
    // The text the rule matched at the seed; the fix must have taken it away.
    let seed_text = hits_vulnerable
        .iter()
        .find(|h| at_seed(h))
        .map(|h| h.text.trim().to_string());
    let hit_seed = seed_text.is_some();
    let still_there = seed_text.as_deref().is_some_and(|t| {
        hits_fixed
            .iter()
            .any(|h| h.file == input.file_path && h.text.trim() == t)
    });
    let (verdict, note) = if !hit_seed {
        (
            RuleVerdict::Misses,
            "the rule does not fire on the sink it was made from".to_string(),
        )
    } else if still_there {
        (
            RuleVerdict::OverBroad,
            "the line the rule matched at the sink is still matched in the fixed tree, so the rule does not tell the fix from the bug".to_string(),
        )
    } else {
        (
            RuleVerdict::Anchored,
            "the rule fires on the original sink and not on its fix".to_string(),
        )
    };
    let note = if matches!(engine, RuleEngine::Local) {
        format!(
            "{note}. This is an approximation: the built-in matcher reads one line at a time and cannot see syntax, so install opengrep for a syntax-aware verdict"
        )
    } else {
        note
    };
    let candidates = hits_vulnerable
        .iter()
        .filter(|h| !at_seed(h))
        .cloned()
        .collect();
    let report = VariantRunReport {
        engine: engine.label(),
        rule_id: rule.rule_id.clone(),
        verdict,
        seed_file: input.file_path.clone(),
        seed_line: input.line,
        hits_vulnerable,
        hits_fixed,
        candidates,
        note,
    };
    Ok((rule, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(tag: &str, file: &str, text: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("penta-vv-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(dir.join(file), text).unwrap_or_else(|e| panic!("{e}"));
        dir
    }

    fn input(file: &str, line: u32, snippet: &str, class: &str) -> VariantFindingInput {
        VariantFindingInput {
            finding_id: "F-1".into(),
            title: "SQL injection in product search".into(),
            severity: "high".into(),
            vuln_class: class.into(),
            file_path: file.into(),
            line,
            sink_snippet: snippet.into(),
            language_hint: None,
            sink_kind: None,
        }
    }

    const VULN: &str = "function a(db, term) {\n  return db.query(\"SELECT * FROM p WHERE n LIKE '%\" + term + \"%'\");\n}\nfunction b(db, id) {\n  return db.query(\"SELECT * FROM u WHERE id=\" + id);\n}\n";
    const FIXED: &str = "function a(db, term) {\n  return db.query(\"SELECT * FROM p WHERE n LIKE ?\", ['%' + term + '%']);\n}\nfunction b(db, id) {\n  return db.query(\"SELECT * FROM u WHERE id=\" + id);\n}\n";

    #[tokio::test]
    async fn a_rule_that_separates_vulnerable_from_fixed_is_anchored_and_lists_the_other_site_as_a_candidate()
     {
        let (v, f) = (tree("a-v", "app.js", VULN), tree("a-f", "app.js", FIXED));
        let (_, r) = validate_variant_rule(
            &RuleEngine::Local,
            &input("app.js", 2, "db.query(\"SELECT\" + term)", "CWE-89"),
            &v,
            &f,
            &std::env::temp_dir().join("penta-vv-scratch"),
            &std::env::temp_dir().join("penta-vv-ws"),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.verdict, RuleVerdict::Anchored, "{r:?}");
        assert_eq!(r.candidates.len(), 1);
        assert_eq!(r.candidates[0].line, 5);
        assert_eq!(r.engine, "line-regex approximation");
        assert!(r.note.contains("one line at a time"), "{}", r.note);
    }

    #[tokio::test]
    async fn a_rule_that_cannot_see_its_own_sink_misses() {
        let src = "function a(db, term) {\n  const sql = \"SELECT \" + term;\n  return db.query(sql);\n}\n";
        let (v, f) = (tree("m-v", "app.js", src), tree("m-f", "app.js", src));
        let (_, r) = validate_variant_rule(
            &RuleEngine::Local,
            &input("app.js", 3, "db.query(sql)", "CWE-89"),
            &v,
            &f,
            &std::env::temp_dir().join("penta-vv-scratch"),
            &std::env::temp_dir().join("penta-vv-ws"),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.verdict, RuleVerdict::Misses);
    }

    #[tokio::test]
    async fn a_rule_that_fires_on_the_fix_too_is_over_broad() {
        let vuln = "async function g(req) {\n  return fetch(req.query.url);\n}\n";
        let fixed = "async function g(req) {\n  if (!allowed(req.query.url)) throw new Error('no');\n  return fetch(req.query.url);\n}\n";
        let (v, f) = (tree("o-v", "app.js", vuln), tree("o-f", "app.js", fixed));
        let mut seed = input("app.js", 2, "fetch(req.query.url)", "CWE-918");
        seed.sink_kind = Some(crate::variant::VariantSinkKind::SsrfFetch);
        let (_, r) = validate_variant_rule(
            &RuleEngine::Local,
            &seed,
            &v,
            &f,
            &std::env::temp_dir().join("penta-vv-scratch"),
            &std::env::temp_dir().join("penta-vv-ws"),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r.verdict, RuleVerdict::OverBroad, "{r:?}");
    }

    #[test]
    fn a_seed_is_read_from_the_root_causes_sink() {
        let (v, _) = (tree("s-v", "app.js", VULN), ());
        let repo = ConfinedRepo::open(&v).unwrap_or_else(|e| panic!("{e}"));
        let rc = RootCause {
            sink: Some(domain::review::rootcause::SinkRef {
                rule_id: "penta.sql-injection".into(),
                file: "app.js".into(),
                line: 2,
            }),
            cwe: Some("CWE-89".into()),
            ..RootCause::default()
        };
        let i =
            input_from_root_cause(&rc, &repo, "F-1", "t", "high").unwrap_or_else(|e| panic!("{e}"));
        assert!(i.sink_snippet.starts_with("return db.query("));
        assert!(input_from_root_cause(&RootCause::default(), &repo, "F", "t", "high").is_err());
    }
}
