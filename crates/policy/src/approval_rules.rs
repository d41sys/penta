//! Persisted command approval rules (`string`, `regex`, safe AST `argv_prefix`)
//! with a code-owned Always-Allow Denylist inspired by ARTEX (`intercept/argv.go`,
//! `intercept/alwaysallow_denylist.go`).

use std::io::Cursor;

use brush_parser::ast::{Command, CommandPrefixOrSuffixItem};
use brush_parser::{Parser, ParserOptions};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::shell_ast::parse_shell_commands;

pub(crate) const REGEX_SIZE_LIMIT_BYTES: usize = 256 * 1024;

const TRUSTED_SYSTEM_BIN_DIRS: &[&str] =
    &["/usr/bin", "/usr/local/bin", "/bin", "/opt/homebrew/bin"];

const VERSIONED_DENYLIST_FAMILIES: &[&str] = &["python", "ruby", "perl", "php", "lua"];

/// Binaries that may NEVER be permanently auto-allowed via an `allow` rule because
/// they can execute arbitrary payloads, escalate privilege, or launch destructive scans.
pub const ALWAYS_ALLOW_DENYLIST: &[&str] = &[
    "sh",
    "sh.exe",
    "bash",
    "bash.exe",
    "zsh",
    "dash",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "pwsh",
    "pwsh.exe",
    "powershell",
    "powershell.exe",
    "cmd",
    "cmd.exe",
    "wsl",
    "wsl.exe",
    "python",
    "python.exe",
    "python3",
    "python3.exe",
    "pythonw",
    "pythonw.exe",
    "perl",
    "perl.exe",
    "ruby",
    "ruby.exe",
    "node",
    "node.exe",
    "deno",
    "bun",
    "php",
    "php.exe",
    "lua",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "env",
    "timeout",
    "nohup",
    "nice",
    "command",
    "eval",
    "exec",
    "busybox",
    "gdb",
    "strace",
    "ltrace",
    "expect",
    "tclsh",
    "wish",
    "script",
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

/// Why a rule the operator tried to save was refused (ARTEX `validateInterceptRuleReq`).
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ApprovalRuleError {
    #[error("unknown match kind '{0}': expected 'string', 'regex', or 'argv_prefix'")]
    UnknownMatchKind(String),
    #[error("unknown action '{0}': expected 'allow', 'ask', or 'deny'")]
    UnknownAction(String),
    #[error("rule name cannot be empty")]
    EmptyName,
    #[error("pattern cannot be empty")]
    EmptyPattern,
    #[error("pattern is not a valid regular expression: {0}")]
    InvalidRegex(String),
    #[error(transparent)]
    AlwaysAllow(#[from] AlwaysAllowError),
}

impl std::str::FromStr for ApprovalMatchKind {
    type Err = ApprovalRuleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "string" => Ok(Self::String),
            "regex" => Ok(Self::Regex),
            "argv_prefix" => Ok(Self::ArgvPrefix),
            other => Err(ApprovalRuleError::UnknownMatchKind(other.to_string())),
        }
    }
}

impl std::str::FromStr for ApprovalRuleAction {
    type Err = ApprovalRuleError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "allow" => Ok(Self::Allow),
            "ask" => Ok(Self::Ask),
            "deny" => Ok(Self::Deny),
            other => Err(ApprovalRuleError::UnknownAction(other.to_string())),
        }
    }
}

/// Parse a rule as the operator submitted it, refusing anything the evaluator would silently
/// skip: an unknown kind or action, an empty name or pattern, a regex that does not compile, or an
/// argv-prefix allow that `validate_always_allow_prefix` rejects.
pub fn parse_approval_rule(
    id: String,
    name: String,
    enabled: bool,
    match_kind: &str,
    pattern: String,
    action: &str,
) -> Result<ApprovalRule, ApprovalRuleError> {
    let match_kind: ApprovalMatchKind = match_kind.parse()?;
    let action: ApprovalRuleAction = action.parse()?;
    if name.trim().is_empty() {
        return Err(ApprovalRuleError::EmptyName);
    }
    if pattern.trim().is_empty() {
        return Err(ApprovalRuleError::EmptyPattern);
    }
    match match_kind {
        ApprovalMatchKind::Regex => {
            RegexBuilder::new(&pattern)
                .size_limit(REGEX_SIZE_LIMIT_BYTES)
                .build()
                .map_err(|e| ApprovalRuleError::InvalidRegex(e.to_string()))?;
        }
        ApprovalMatchKind::ArgvPrefix if action == ApprovalRuleAction::Allow => {
            validate_always_allow_prefix(&pattern)?;
        }
        ApprovalMatchKind::ArgvPrefix | ApprovalMatchKind::String => {}
    }
    Ok(ApprovalRule {
        id,
        name,
        enabled,
        match_kind,
        pattern,
        action,
    })
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AlwaysAllowError {
    #[error("command is empty")]
    Empty,
    #[error(
        "compound shell syntax (pipelines, chains, redirects, or subshells) cannot be auto-allowed"
    )]
    CompoundSyntax,
    #[error("environment variable prefix assignments cannot be auto-allowed")]
    EnvAssignment,
    #[error("shell parse error: {0}")]
    ParseFailed(String),
    #[error("binary '{0}' is on the always-allow denylist and always requires explicit review")]
    DenylistedBinary(String),
}

/// Check whether `binary` (path or bare name) is protected by `ALWAYS_ALLOW_DENYLIST`
/// or a versioned interpreter family (`python*`, `ruby*`, `perl*`, `php*`, `lua*`).
#[must_use]
pub fn is_always_allow_denylisted(binary: &str) -> bool {
    let base = binary
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(binary)
        .trim()
        .to_ascii_lowercase();
    if base.is_empty() {
        return false;
    }
    if ALWAYS_ALLOW_DENYLIST.contains(&base.as_str()) {
        return true;
    }
    let stem = base.strip_suffix(".exe").unwrap_or(&base);
    if ALWAYS_ALLOW_DENYLIST.contains(&stem) {
        return true;
    }
    VERSIONED_DENYLIST_FAMILIES.iter().any(|family| {
        stem.strip_prefix(family).is_some_and(|rest| {
            !rest.is_empty()
                && rest.as_bytes()[0].is_ascii_digit()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'm' | b'w'))
        })
    })
}

/// Validate whether a command string is eligible for a safe `argv_prefix` Always-Allow rule.
/// Rejects pipelines, subshells, logical chains, redirections, prefix env assignments,
/// and denylisted binaries.
pub fn validate_always_allow_prefix(command_line: &str) -> Result<Vec<String>, AlwaysAllowError> {
    let trimmed = command_line.trim();
    if trimmed.is_empty() {
        return Err(AlwaysAllowError::Empty);
    }
    if contains_compound_shell_syntax(trimmed) {
        return Err(AlwaysAllowError::CompoundSyntax);
    }
    match inspect_single_simple_command(trimmed) {
        SimpleCommandCheck::PlainSingle => {}
        SimpleCommandCheck::PrefixEnvAssignment => return Err(AlwaysAllowError::EnvAssignment),
        SimpleCommandCheck::CompoundOrRedirect => return Err(AlwaysAllowError::CompoundSyntax),
        SimpleCommandCheck::ParseError(err) => return Err(AlwaysAllowError::ParseFailed(err)),
    }
    let parsed = parse_shell_commands(trimmed).map_err(AlwaysAllowError::ParseFailed)?;
    if parsed.is_empty() {
        return Err(AlwaysAllowError::Empty);
    }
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
/// Priority: `Deny` > `Ask` > `Allow`.
///
/// Any `Allow` rule (`String`, `Regex`, or `ArgvPrefix`) fails closed when the command:
/// - fails to parse or produces no executable command,
/// - contains compound shell syntax (`;`, `&&`, `||`, `|`, `>`, `<`, `$(`, `` ` ``, newlines),
/// - carries prefix environment variable assignments (`LD_PRELOAD=...`, `PATH=...`, `KEY=VAL cmd`),
/// - invokes multiple commands or any binary on `ALWAYS_ALLOW_DENYLIST`.
#[must_use]
pub fn evaluate_approval_rules(
    command_line: &str,
    rules: &[ApprovalRule],
) -> Option<ApprovalRuleMatch> {
    let parsed_cmds = parse_shell_commands(command_line).ok();
    let is_compound = contains_compound_shell_syntax(command_line);
    let simple_check = inspect_single_simple_command(command_line);
    let allow_eligible = !is_compound
        && matches!(simple_check, SimpleCommandCheck::PlainSingle)
        && parsed_cmds.as_ref().is_some_and(|cmds| {
            cmds.len() == 1 && !cmds.iter().any(|c| is_always_allow_denylisted(&c.program))
        });

    let mut best: Option<ApprovalRuleMatch> = None;

    for rule in rules.iter().filter(|r| r.enabled) {
        if rule.action == ApprovalRuleAction::Allow && !allow_eligible {
            continue;
        }
        let matched = match rule.match_kind {
            ApprovalMatchKind::String => {
                !rule.pattern.is_empty() && command_line.contains(&rule.pattern)
            }
            ApprovalMatchKind::Regex => {
                !rule.pattern.is_empty()
                    && RegexBuilder::new(&rule.pattern)
                        .size_limit(REGEX_SIZE_LIMIT_BYTES)
                        .build()
                        .map(|re| re.is_match(command_line))
                        .unwrap_or(false)
            }
            ApprovalMatchKind::ArgvPrefix => parsed_cmds.as_ref().is_some_and(|cmds| {
                if rule.action == ApprovalRuleAction::Allow {
                    // Allow already required a single plain command above.
                    cmds.len() == 1
                        && matches_argv_prefix(&cmds[0].program, &cmds[0].args, &rule.pattern)
                } else {
                    // Deny and Ask meet every call of a compound command (ARTEX argv_compound.go).
                    cmds.iter()
                        .any(|c| matches_argv_prefix(&c.program, &c.args, &rule.pattern))
                }
            }),
        };

        if !matched {
            continue;
        }
        if let Some(decided) = rank_match(&mut best, rule) {
            return Some(decided);
        }
    }

    best
}

/// Keep the strongest match so far (`Deny` > `Ask` > `Allow`); a `Deny` decides at once.
fn rank_match(
    best: &mut Option<ApprovalRuleMatch>,
    rule: &ApprovalRule,
) -> Option<ApprovalRuleMatch> {
    let candidate = ApprovalRuleMatch {
        rule_id: rule.id.clone(),
        rule_name: rule.name.clone(),
        action: rule.action,
        reason: format!("matched {:?} rule '{}'", rule.match_kind, rule.name),
    };
    match (&*best, candidate.action) {
        (_, ApprovalRuleAction::Deny) => return Some(candidate),
        (None, _) => *best = Some(candidate),
        (Some(prev), ApprovalRuleAction::Ask) if prev.action == ApprovalRuleAction::Allow => {
            *best = Some(candidate);
        }
        _ => {}
    }
    None
}

/// Evaluate persisted approval rules against a non-shell tool call (agent tool, ACP permission).
/// `String` and `Regex` rules match the tool name or its JSON input text, as ARTEX rules with
/// `match_target` `tool_name` / `tool_input` do; `ArgvPrefix` rules describe shell commands and
/// never match a tool call. Priority: `Deny` > `Ask` > `Allow`.
#[must_use]
pub fn evaluate_tool_call_rules(
    tool_name: &str,
    input: &str,
    rules: &[ApprovalRule],
) -> Option<ApprovalRuleMatch> {
    let mut best: Option<ApprovalRuleMatch> = None;
    for rule in rules.iter().filter(|r| r.enabled && !r.pattern.is_empty()) {
        let matched = match rule.match_kind {
            ApprovalMatchKind::String => {
                tool_name.contains(&rule.pattern) || input.contains(&rule.pattern)
            }
            ApprovalMatchKind::Regex => RegexBuilder::new(&rule.pattern)
                .size_limit(REGEX_SIZE_LIMIT_BYTES)
                .build()
                .is_ok_and(|re| re.is_match(tool_name) || re.is_match(input)),
            ApprovalMatchKind::ArgvPrefix => false,
        };
        if !matched {
            continue;
        }
        if let Some(decided) = rank_match(&mut best, rule) {
            return Some(decided);
        }
    }
    best
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SimpleCommandCheck {
    PlainSingle,
    PrefixEnvAssignment,
    CompoundOrRedirect,
    ParseError(String),
}

fn inspect_single_simple_command(input: &str) -> SimpleCommandCheck {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return SimpleCommandCheck::ParseError("empty command".to_string());
    }
    let mut parser = Parser::new(Cursor::new(trimmed.as_bytes()), &ParserOptions::default());
    let program = match parser.parse_program() {
        Ok(p) => p,
        Err(err) => return SimpleCommandCheck::ParseError(err.to_string()),
    };
    if program.complete_commands.len() != 1 {
        return SimpleCommandCheck::CompoundOrRedirect;
    }
    let list = &program.complete_commands[0];
    if list.0.len() != 1 {
        return SimpleCommandCheck::CompoundOrRedirect;
    }
    let and_or = &list.0[0].0;
    if !and_or.additional.is_empty() || and_or.first.seq.len() != 1 {
        return SimpleCommandCheck::CompoundOrRedirect;
    }
    let Command::Simple(simple) = &and_or.first.seq[0] else {
        return SimpleCommandCheck::CompoundOrRedirect;
    };
    if let Some(prefix) = &simple.prefix {
        for item in &prefix.0 {
            match item {
                CommandPrefixOrSuffixItem::AssignmentWord(_, _) => {
                    return SimpleCommandCheck::PrefixEnvAssignment;
                }
                CommandPrefixOrSuffixItem::IoRedirect(_)
                | CommandPrefixOrSuffixItem::ProcessSubstitution(_, _) => {
                    return SimpleCommandCheck::CompoundOrRedirect;
                }
                CommandPrefixOrSuffixItem::Word(_) => {}
            }
        }
    }
    if simple.word_or_name.is_none() {
        return SimpleCommandCheck::ParseError("no executable command".to_string());
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            match item {
                CommandPrefixOrSuffixItem::IoRedirect(_)
                | CommandPrefixOrSuffixItem::ProcessSubstitution(_, _) => {
                    return SimpleCommandCheck::CompoundOrRedirect;
                }
                CommandPrefixOrSuffixItem::AssignmentWord(_, _) => {
                    return SimpleCommandCheck::PrefixEnvAssignment;
                }
                CommandPrefixOrSuffixItem::Word(_) => {}
            }
        }
    }
    SimpleCommandCheck::PlainSingle
}

fn matches_argv_prefix(program: &str, args: &[String], prefix_pattern: &str) -> bool {
    if contains_compound_shell_syntax(prefix_pattern)
        || !matches!(
            inspect_single_simple_command(prefix_pattern),
            SimpleCommandCheck::PlainSingle
        )
    {
        return false;
    }
    let Ok(prefix_cmds) = parse_shell_commands(prefix_pattern) else {
        return false;
    };
    // The command as written comes last, after what it runs (`trap cleanup EXIT`).
    let Some(pcmd) = prefix_cmds.last() else {
        return false;
    };
    if !program_matches_rule(program, &pcmd.program) {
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

fn program_matches_rule(command_prog: &str, rule_prog: &str) -> bool {
    let rule_has_sep = rule_prog.contains(['/', '\\']);
    let cmd_has_sep = command_prog.contains(['/', '\\']);

    if rule_has_sep {
        if !cmd_has_sep {
            return false;
        }
        return normalize_prog_path(command_prog) == normalize_prog_path(rule_prog);
    }

    if !cmd_has_sep {
        return rule_prog.eq_ignore_ascii_case(command_prog);
    }

    // Rule specifies a bare command name (e.g. `httpx`), while command specifies an explicit path.
    // Reject relative/untrusted paths (e.g. `./httpx`, `/tmp/attacker/httpx`, traversal segments)
    // and only permit exact binaries inside standard system bin directories.
    let norm_cmd = normalize_prog_path(command_prog);
    if norm_cmd.split('/').any(|seg| seg == ".." || seg == ".") {
        return false;
    }
    let Some((dir, base)) = norm_cmd.rsplit_once('/') else {
        return false;
    };
    TRUSTED_SYSTEM_BIN_DIRS.contains(&dir) && rule_prog.eq_ignore_ascii_case(base)
}

fn normalize_prog_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut out = String::with_capacity(replaced.len());
    let mut prev_slash = false;
    for ch in replaced.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out
}

fn contains_compound_shell_syntax(input: &str) -> bool {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let chars: Vec<char> = input.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        if matches!(ch, '\n' | '\r') {
            return true;
        }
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
        if !in_double && matches!(ch, '|' | ';' | '&' | '>' | '<') {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allow_rule(id: &str, kind: ApprovalMatchKind, pattern: &str) -> ApprovalRule {
        ApprovalRule {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            match_kind: kind,
            pattern: pattern.to_string(),
            action: ApprovalRuleAction::Allow,
        }
    }

    #[test]
    fn fails_closed_on_unparseable_empty_or_compound_commands_for_all_allow_kinds() {
        let rules = vec![
            allow_rule("str-httpx", ApprovalMatchKind::String, "httpx"),
            allow_rule("re-httpx", ApprovalMatchKind::Regex, r"^httpx"),
            allow_rule("argv-httpx", ApprovalMatchKind::ArgvPrefix, "httpx -silent"),
        ];

        // Plain benign command matches Allow
        assert_eq!(
            evaluate_approval_rules("httpx -silent -u http://127.0.0.1:3000", &rules)
                .map(|m| m.action),
            Some(ApprovalRuleAction::Allow)
        );

        // Unparseable shell command must NEVER be auto-allowed
        assert!(evaluate_approval_rules("httpx -silent 'unclosed quote", &rules).is_none());
        // Empty / comment-only command (parses to empty Vec) must NEVER be auto-allowed
        assert!(evaluate_approval_rules("# httpx -silent", &rules).is_none());
        assert!(evaluate_approval_rules("   ", &rules).is_none());

        // Compound syntax blocked for String, Regex, AND ArgvPrefix Allow rules
        for compound in [
            "httpx -silent; id",
            "httpx -silent && id",
            "httpx -silent || id",
            "httpx -silent | tee /tmp/x",
            "httpx -silent > /tmp/out",
            "httpx -silent < /etc/passwd",
            "httpx -silent $(whoami)",
            "httpx -silent `whoami`",
            "httpx -silent\nid",
        ] {
            assert!(
                evaluate_approval_rules(compound, &rules).is_none(),
                "compound command must not be auto-allowed: {compound}"
            );
        }
    }

    #[test]
    fn rejects_prefix_env_assignments_on_allow_rules_and_prefix_validation() {
        let rules = vec![
            allow_rule("str-httpx", ApprovalMatchKind::String, "httpx"),
            allow_rule("re-httpx", ApprovalMatchKind::Regex, r"httpx"),
            allow_rule("argv-httpx", ApprovalMatchKind::ArgvPrefix, "httpx -silent"),
        ];

        for env_cmd in [
            "LD_PRELOAD=/tmp/evil.so httpx -silent",
            "PATH=/tmp/evil:/usr/bin httpx -silent",
            "FOO=bar httpx -silent -u http://127.0.0.1:3000",
        ] {
            assert!(
                evaluate_approval_rules(env_cmd, &rules).is_none(),
                "prefix env assignment must not be auto-allowed: {env_cmd}"
            );
            assert_eq!(
                validate_always_allow_prefix(env_cmd),
                Err(AlwaysAllowError::EnvAssignment),
                "validate_always_allow_prefix must reject env assignment: {env_cmd}"
            );
        }
    }

    #[test]
    fn argv_prefix_enforces_exact_explicit_paths_and_blocks_untrusted_path_hijack() {
        let bare_rule = vec![allow_rule(
            "bare",
            ApprovalMatchKind::ArgvPrefix,
            "httpx -silent",
        )];
        assert!(evaluate_approval_rules("httpx -silent", &bare_rule).is_some());
        assert!(evaluate_approval_rules("/usr/bin/httpx -silent", &bare_rule).is_some());
        assert!(
            evaluate_approval_rules("/tmp/attacker/httpx -silent", &bare_rule).is_none(),
            "untrusted path must not hijack bare httpx rule"
        );
        assert!(
            evaluate_approval_rules("./httpx -silent", &bare_rule).is_none(),
            "relative ./httpx must not hijack bare httpx rule"
        );
        assert!(
            evaluate_approval_rules("/usr/bin/../tmp/httpx -silent", &bare_rule).is_none(),
            "traversal path must not hijack bare httpx rule"
        );

        let explicit_rule = vec![allow_rule(
            "explicit",
            ApprovalMatchKind::ArgvPrefix,
            "/usr/local/bin/httpx -silent",
        )];
        assert!(evaluate_approval_rules("/usr/local/bin/httpx -silent", &explicit_rule).is_some());
        assert!(evaluate_approval_rules("/tmp/attacker/httpx -silent", &explicit_rule).is_none());
        assert!(evaluate_approval_rules("httpx -silent", &explicit_rule).is_none());
    }

    #[test]
    fn denylist_blocks_versioned_interpreters_wrappers_debuggers_and_windows_shells() {
        for bin in [
            "python3.11",
            "python3.12",
            "python2.7",
            "/usr/bin/python3.12",
            "ruby3.2",
            "perl5.38",
            "php8.3",
            "awk",
            "gawk",
            "mawk",
            "timeout",
            "nohup",
            "nice",
            "command",
            "eval",
            "exec",
            "busybox",
            "gdb",
            "strace",
            "bash.exe",
            "sh.exe",
            "pwsh.exe",
            "C:\\Windows\\System32\\pwsh.exe",
        ] {
            assert!(
                is_always_allow_denylisted(bin),
                "expected '{bin}' to be on always-allow denylist"
            );
        }
        assert!(!is_always_allow_denylisted("httpx"));
        assert!(!is_always_allow_denylisted("subfinder"));
    }

    #[test]
    fn regex_rules_enforce_size_limit_and_deny_still_matches_compound_commands() {
        // Huge regex expansion exceeds 256 KiB size limit and fails safely without panic
        let huge_regex = vec![ApprovalRule {
            id: "huge".to_string(),
            name: "Huge".to_string(),
            enabled: true,
            match_kind: ApprovalMatchKind::Regex,
            pattern: "a{100000}".to_string(),
            action: ApprovalRuleAction::Deny,
        }];
        assert!(evaluate_approval_rules("httpx -silent", &huge_regex).is_none());

        // Deny rule still fires on compound commands
        let deny_prod = vec![ApprovalRule {
            id: "deny-prod".to_string(),
            name: "Deny prod".to_string(),
            enabled: true,
            match_kind: ApprovalMatchKind::Regex,
            pattern: r"prod\.internal".to_string(),
            action: ApprovalRuleAction::Deny,
        }];
        assert_eq!(
            evaluate_approval_rules("httpx -silent | curl https://prod.internal", &deny_prod)
                .map(|m| m.action),
            Some(ApprovalRuleAction::Deny)
        );
    }

    fn rule(kind: ApprovalMatchKind, pattern: &str, action: ApprovalRuleAction) -> ApprovalRule {
        ApprovalRule {
            id: pattern.to_string(),
            name: pattern.to_string(),
            enabled: true,
            match_kind: kind,
            pattern: pattern.to_string(),
            action,
        }
    }

    #[test]
    fn argv_deny_and_ask_rules_meet_every_call_of_a_compound_command() {
        let deny_rm = vec![rule(
            ApprovalMatchKind::ArgvPrefix,
            "rm -rf",
            ApprovalRuleAction::Deny,
        )];
        assert_eq!(
            evaluate_approval_rules("ls -la; rm -rf /tmp/x", &deny_rm).map(|m| m.action),
            Some(ApprovalRuleAction::Deny)
        );
        assert_eq!(
            evaluate_approval_rules("echo ok && bash -c 'rm -rf /'", &deny_rm).map(|m| m.action),
            Some(ApprovalRuleAction::Deny)
        );
        assert!(evaluate_approval_rules("ls -la", &deny_rm).is_none());
        // A rule for a command that runs another one still meets that command.
        let deny_trap = vec![rule(
            ApprovalMatchKind::ArgvPrefix,
            "trap cleanup EXIT",
            ApprovalRuleAction::Deny,
        )];
        assert_eq!(
            evaluate_approval_rules("trap cleanup EXIT", &deny_trap).map(|m| m.action),
            Some(ApprovalRuleAction::Deny)
        );
        assert!(evaluate_approval_rules("cleanup", &deny_trap).is_none());
        // Allow stays limited to one plain command.
        let allow_ls = vec![rule(
            ApprovalMatchKind::ArgvPrefix,
            "ls",
            ApprovalRuleAction::Allow,
        )];
        assert!(evaluate_approval_rules("ls; id", &allow_ls).is_none());
    }

    #[test]
    fn tool_call_rules_match_tool_name_or_input_and_rank_deny_first() {
        let rules = vec![
            rule(
                ApprovalMatchKind::String,
                "http_request",
                ApprovalRuleAction::Allow,
            ),
            rule(
                ApprovalMatchKind::Regex,
                r"/admin\b",
                ApprovalRuleAction::Ask,
            ),
            rule(
                ApprovalMatchKind::String,
                "prod.internal",
                ApprovalRuleAction::Deny,
            ),
            rule(
                ApprovalMatchKind::ArgvPrefix,
                "list_assets",
                ApprovalRuleAction::Deny,
            ),
        ];
        let action = |name: &str, input: &str| {
            evaluate_tool_call_rules(name, input, &rules).map(|m| m.action)
        };
        assert_eq!(
            action("http_request", r#"{"url":"http://127.0.0.1:3000/"}"#),
            Some(ApprovalRuleAction::Allow)
        );
        assert_eq!(
            action("http_request", r#"{"url":"http://127.0.0.1:3000/admin"}"#),
            Some(ApprovalRuleAction::Ask)
        );
        assert_eq!(
            action("http_request", r#"{"url":"https://prod.internal/admin"}"#),
            Some(ApprovalRuleAction::Deny)
        );
        // argv_prefix rules are for shell commands only.
        assert_eq!(action("list_assets", "{}"), None);
    }
}
