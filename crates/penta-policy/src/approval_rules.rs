//! Persisted command approval rules (`string`, `regex`, safe AST `argv_prefix`)
//! with a code-owned Always-Allow Denylist inspired by ARTEX (`intercept/argv.go`,
//! `intercept/alwaysallow_denylist.go`).

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::shell_ast::parse_shell_commands;

/// Binaries that may NEVER be permanently auto-allowed via an `allow` rule because
/// they can execute arbitrary payloads, escalate privilege, or launch destructive scans.
pub const ALWAYS_ALLOW_DENYLIST: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "pwsh",
    "powershell",
    "cmd",
    "cmd.exe",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "deno",
    "bun",
    "php",
    "lua",
    "env",
    "sudo",
    "su",
    "doas",
    "xargs",
    "find",
    "chmod",
    "chown",
    "rm",
    "dd",
    "mkfs",
    "sqlmap",
    "msfconsole",
    "msfvenom",
    "hydra",
    "medusa",
    "nmap",
    "masscan",
    "docker",
    "podman",
    "kubectl",
    "ssh",
    "scp",
    "nc",
    "ncat",
    "socat",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalRuleAction {
    Allow,
    Ask,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMatchKind {
    String,
    Regex,
    ArgvPrefix,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub match_kind: ApprovalMatchKind,
    pub pattern: String,
    pub action: ApprovalRuleAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRuleMatch {
    pub rule_id: String,
    pub rule_name: String,
    pub action: ApprovalRuleAction,
    pub reason: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AlwaysAllowError {
    #[error("command is empty")]
    Empty,
    #[error(
        "compound shell syntax (pipelines, chains, redirects, or subshells) cannot be auto-allowed"
    )]
    CompoundSyntax,
    #[error("shell parse error: {0}")]
    ParseFailed(String),
    #[error("binary '{0}' is on the always-allow denylist and always requires explicit review")]
    DenylistedBinary(String),
}

/// Check whether `binary` (path or bare name) is protected by `ALWAYS_ALLOW_DENYLIST`.
#[must_use]
pub fn is_always_allow_denylisted(binary: &str) -> bool {
    let base = binary
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(binary)
        .trim()
        .to_ascii_lowercase();
    ALWAYS_ALLOW_DENYLIST.contains(&base.as_str())
}

/// Validate whether a command string is eligible for a safe `argv_prefix` Always-Allow rule.
/// Rejects pipelines, subshells, logical chains, redirections, and denylisted binaries.
pub fn validate_always_allow_prefix(command_line: &str) -> Result<Vec<String>, AlwaysAllowError> {
    let trimmed = command_line.trim();
    if trimmed.is_empty() {
        return Err(AlwaysAllowError::Empty);
    }
    if contains_compound_shell_syntax(trimmed) {
        return Err(AlwaysAllowError::CompoundSyntax);
    }
    let parsed = parse_shell_commands(trimmed).map_err(AlwaysAllowError::ParseFailed)?;
    for cmd in &parsed {
        if is_always_allow_denylisted(&cmd.program) {
            let base = cmd
                .program
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(&cmd.program)
                .to_ascii_lowercase();
            return Err(AlwaysAllowError::DenylistedBinary(base));
        }
    }
    if parsed.len() != 1 {
        return Err(AlwaysAllowError::CompoundSyntax);
    }
    let cmd = &parsed[0];
    let mut argv = Vec::with_capacity(1 + cmd.args.len());
    argv.push(cmd.program.clone());
    argv.extend(cmd.args.iter().cloned());
    Ok(argv)
}

/// Evaluate persisted approval rules against a shell command.
/// Priority: `Deny` > `Ask` > `Allow`. Any `Allow` rule matching a denylisted binary or compound
/// command for `ArgvPrefix` is ignored fail-closed.
#[must_use]
pub fn evaluate_approval_rules(
    command_line: &str,
    rules: &[ApprovalRule],
) -> Option<ApprovalRuleMatch> {
    let parsed_cmds = parse_shell_commands(command_line).ok();
    let is_compound = contains_compound_shell_syntax(command_line);
    let has_denylisted = parsed_cmds
        .as_ref()
        .is_some_and(|cmds| cmds.iter().any(|c| is_always_allow_denylisted(&c.program)));

    let mut best: Option<ApprovalRuleMatch> = None;

    for rule in rules.iter().filter(|r| r.enabled) {
        if rule.action == ApprovalRuleAction::Allow && has_denylisted {
            continue;
        }
        let matched = match rule.match_kind {
            ApprovalMatchKind::String => {
                !rule.pattern.is_empty() && command_line.contains(&rule.pattern)
            }
            ApprovalMatchKind::Regex => {
                !rule.pattern.is_empty()
                    && Regex::new(&rule.pattern)
                        .map(|re| re.is_match(command_line))
                        .unwrap_or(false)
            }
            ApprovalMatchKind::ArgvPrefix => {
                if is_compound {
                    false
                } else if let Some(cmds) = &parsed_cmds {
                    cmds.len() == 1
                        && matches_argv_prefix(&cmds[0].program, &cmds[0].args, &rule.pattern)
                } else {
                    false
                }
            }
        };

        if !matched {
            continue;
        }

        let candidate = ApprovalRuleMatch {
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            action: rule.action,
            reason: format!("matched {:?} rule '{}'", rule.match_kind, rule.name),
        };

        match (&best, candidate.action) {
            (_, ApprovalRuleAction::Deny) => return Some(candidate),
            (None, _) => best = Some(candidate),
            (Some(prev), ApprovalRuleAction::Ask) if prev.action == ApprovalRuleAction::Allow => {
                best = Some(candidate);
            }
            _ => {}
        }
    }

    best
}

fn matches_argv_prefix(program: &str, args: &[String], prefix_pattern: &str) -> bool {
    let Ok(prefix_cmds) = parse_shell_commands(prefix_pattern) else {
        return false;
    };
    if prefix_cmds.len() != 1 {
        return false;
    }
    let pcmd = &prefix_cmds[0];
    let p_base = pcmd
        .program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(&pcmd.program);
    let c_base = program.rsplit(['/', '\\']).next().unwrap_or(program);
    if !p_base.eq_ignore_ascii_case(c_base) {
        return false;
    }
    if pcmd.args.len() > args.len() {
        return false;
    }
    pcmd.args
        .iter()
        .zip(args.iter())
        .all(|(expected, actual)| expected == actual)
}

fn contains_compound_shell_syntax(input: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let chars: Vec<char> = input.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_double = !in_double;
            continue;
        }
        if !in_double && ch == '\'' {
            in_single = true;
            continue;
        }
        if ch == '`' || (ch == '$' && chars.get(idx + 1) == Some(&'(')) {
            return true;
        }
        if !in_double && matches!(ch, '|' | ';' | '&' | '>' | '<' | '\n') {
            return true;
        }
    }
    false
}
