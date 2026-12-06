//! Pure-Rust Bash AST command inspector powered by `brush-parser`.
//!
//! Uniformly inspects every shell invocation across pipelines, subshells, wrapper commands
//! (`env`, `sudo`, `xargs`, `sh -c`, `bash -c`, `find -exec`), and quote/backslash obfuscation.

use std::io::Cursor;

use brush_parser::ast::{
    AndOr, Command, CommandPrefixOrSuffixItem, CompoundCommand, CompoundList, Pipeline, Program,
    SimpleCommand,
};
use brush_parser::{Parser, ParserOptions};

use crate::scope::{ActionRisk, PolicyDecision, ScopePolicy};

const DENIED_BINARIES: &[&str] = &[
    "mkfs",
    "mkfs.ext4",
    "mkfs.xfs",
    "fdisk",
    "parted",
    "shutdown",
    "reboot",
    "halt",
    "poweroff",
    "dd",
];

const INTRUSIVE_BINARIES: &[&str] = &[
    "sqlmap",
    "msfconsole",
    "msfvenom",
    "hydra",
    "medusa",
    "nikto",
    "nuclei",
    "ffuf",
    "wfuzz",
    "nmap",
    "masscan",
    "gobuster",
    "dirsearch",
    "feroxbuster",
    "wpscan",
    "crackmapexec",
    "netexec",
    "hping3",
    "zmap",
];

const SENSITIVE_PATHS: &[&str] = &[
    "/etc/shadow",
    "/etc/sudoers",
    "/.ssh/",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    "169.254.169.254",
];

/// Parsed simple command extracted from a full Bash AST (after unwrapping quotes, backslashes, and wrappers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedCommand {
    pub program: String,
    pub args: Vec<String>,
}

/// Evaluate a shell command string uniformly using `brush-parser` AST traversal.
#[must_use]
pub fn evaluate_shell_command(command_line: &str) -> PolicyDecision {
    evaluate_shell_command_inner(command_line, false)
}

/// Evaluate a shell command string against `ScopePolicy` (fail-closed under `passive_only_lock`).
///
/// When `policy.passive_only_lock()` is enabled:
/// - All active/intrusive offensive tools (`sqlmap`, `nmap`, `ffuf`, `nuclei`, `hydra`, `nikto`,
///   `masscan`, `gobuster`, `dirsearch`, `wfuzz`, `feroxbuster`, etc.) return `PolicyDecision::Deny`.
/// - Mutating HTTP shell flags (`curl -X POST/PUT/PATCH/DELETE`, `curl -d`/`--data*`/`-F`/`-T`,
///   `wget --post-data`/`--post-file`/`--method=POST`, etc.) return `PolicyDecision::Deny`.
#[must_use]
pub fn evaluate_shell_command_with_policy(
    command_line: &str,
    policy: &ScopePolicy,
) -> PolicyDecision {
    evaluate_shell_command_inner(command_line, policy.passive_only_lock())
}

fn evaluate_shell_command_inner(command_line: &str, passive_only_lock: bool) -> PolicyDecision {
    if command_line.trim().is_empty() {
        return PolicyDecision::Deny {
            reason: "empty shell command rejected".to_string(),
        };
    }

    let extracted = match parse_shell_commands(command_line) {
        Ok(cmds) => cmds,
        Err(err) => {
            return PolicyDecision::Deny {
                reason: format!("unparseable shell command rejected (fail-closed): {err}"),
            };
        }
    };

    if extracted.is_empty() {
        return PolicyDecision::Deny {
            reason: "no executable command parsed (fail-closed)".to_string(),
        };
    }

    let mut highest_risk = ActionRisk::Passive;
    let mut approval_reasons = Vec::new();

    for cmd in &extracted {
        let base = basename(&cmd.program).to_ascii_lowercase();
        let joined_args = cmd.args.join(" ");

        if DENIED_BINARIES.contains(&base.as_str()) {
            return PolicyDecision::Deny {
                reason: format!("destructive command '{base}' is forbidden by policy"),
            };
        }

        if base == "rm" && is_dangerous_rm(&cmd.args) {
            return PolicyDecision::Deny {
                reason: "recursive/root `rm` is forbidden by policy".to_string(),
            };
        }

        for sensitive in SENSITIVE_PATHS {
            if joined_args.contains(sensitive) || cmd.program.contains(sensitive) {
                return PolicyDecision::Deny {
                    reason: format!(
                        "access to sensitive host path/endpoint '{sensitive}' is forbidden"
                    ),
                };
            }
        }

        if INTRUSIVE_BINARIES.contains(&base.as_str()) {
            if passive_only_lock {
                return PolicyDecision::Deny {
                    reason: format!(
                        "passive_only_lock is active (NIST SP 800-82 safety lock): active/intrusive tool '{base}' denied"
                    ),
                };
            }
            highest_risk = ActionRisk::Intrusive;
            approval_reasons.push(format!("active/intrusive offensive tool '{base}'"));
        }

        if passive_only_lock && let Some(reason) = detect_mutating_http_cli(&base, &cmd.args) {
            return PolicyDecision::Deny {
                reason: format!(
                    "passive_only_lock is active (NIST SP 800-82 safety lock): {reason}"
                ),
            };
        }
    }

    if highest_risk == ActionRisk::Intrusive {
        PolicyDecision::RequireApproval {
            reason: approval_reasons.join("; "),
        }
    } else {
        PolicyDecision::Allow
    }
}

fn detect_mutating_http_cli(base: &str, args: &[String]) -> Option<String> {
    match base {
        "curl" => detect_mutating_curl(args),
        "wget" => detect_mutating_wget(args),
        "http" | "https" | "xh" => detect_mutating_httpie(args),
        _ => None,
    }
}

fn detect_mutating_curl(args: &[String]) -> Option<String> {
    const LONG_DATA_FLAGS: &[&str] = &[
        "--data",
        "--data-ascii",
        "--data-binary",
        "--data-raw",
        "--data-urlencode",
        "--json",
        "--form",
        "--form-string",
        "--upload-file",
    ];
    // Short curl flags that consume the remainder of the current token (or next arg) as a value.
    const VALUE_TAKING_SHORT_FLAGS: &[char] = &[
        'H', 'o', 'u', 'A', 'e', 'b', 'c', 'w', 'm', 'x', 'r', 'D', 'K', 'E', 'U', 'z', 'Y', 'y',
        't', 'Q', 'C',
    ];

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if let Some(method) = arg.strip_prefix("--request=") {
            if ActionRisk::from_http_method(method) != ActionRisk::Passive {
                return Some(format!("mutating curl HTTP method '{method}' denied"));
            }
            i += 1;
            continue;
        }
        if arg == "--request" {
            let method = args.get(i + 1).map_or("", String::as_str);
            if method.is_empty() || ActionRisk::from_http_method(method) != ActionRisk::Passive {
                return Some(format!(
                    "mutating curl `--request {}` denied",
                    if method.is_empty() {
                        "<missing>"
                    } else {
                        method
                    }
                ));
            }
            i += 2;
            continue;
        }
        for flag in LONG_DATA_FLAGS {
            if arg == flag || arg.starts_with(&format!("{flag}=")) {
                return Some(format!("mutating curl flag '{flag}' denied"));
            }
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let short = &arg[1..];
            for (byte_idx, ch) in short.char_indices() {
                match ch {
                    'd' | 'F' | 'T' => {
                        return Some(format!("mutating curl flag '-{ch}' denied"));
                    }
                    'X' => {
                        let inline = &short[byte_idx + ch.len_utf8()..];
                        let (method, consumed_next) = if !inline.is_empty() {
                            (inline, false)
                        } else {
                            (args.get(i + 1).map_or("", String::as_str), true)
                        };
                        if method.is_empty()
                            || ActionRisk::from_http_method(method) != ActionRisk::Passive
                        {
                            return Some(format!(
                                "mutating curl `-X {}` denied",
                                if method.is_empty() {
                                    "<missing>"
                                } else {
                                    method
                                }
                            ));
                        }
                        if consumed_next {
                            i += 1;
                        }
                        break;
                    }
                    other if VALUE_TAKING_SHORT_FLAGS.contains(&other) => {
                        // Remaining characters in this token (or next arg) belong to this option's value.
                        let inline = &short[byte_idx + ch.len_utf8()..];
                        if inline.is_empty() {
                            i += 1;
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
        i += 1;
    }
    None
}

fn detect_mutating_wget(args: &[String]) -> Option<String> {
    const MUTATING_WGET_FLAGS: &[&str] =
        &["--post-data", "--post-file", "--body-data", "--body-file"];
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        for flag in MUTATING_WGET_FLAGS {
            if arg == flag || arg.starts_with(&format!("{flag}=")) {
                return Some(format!("mutating wget flag '{flag}' denied"));
            }
        }
        if let Some(method) = arg.strip_prefix("--method=") {
            if ActionRisk::from_http_method(method) != ActionRisk::Passive {
                return Some(format!("mutating wget HTTP method '{method}' denied"));
            }
        } else if arg == "--method" {
            let method = args.get(i + 1).map_or("", String::as_str);
            if method.is_empty() || ActionRisk::from_http_method(method) != ActionRisk::Passive {
                return Some(format!(
                    "mutating wget `--method {}` denied",
                    if method.is_empty() {
                        "<missing>"
                    } else {
                        method
                    }
                ));
            }
            i += 1;
        }
        i += 1;
    }
    None
}

fn detect_mutating_httpie(args: &[String]) -> Option<String> {
    for arg in args {
        if arg.starts_with('-') {
            continue;
        }
        let upper = arg.to_ascii_uppercase();
        if matches!(
            upper.as_str(),
            "POST" | "PUT" | "PATCH" | "DELETE" | "CONNECT" | "TRACE"
        ) {
            return Some(format!("mutating HTTPie method '{upper}' denied"));
        }
    }
    None
}

/// Parse a Bash command string into all leaf `ExtractedCommand`s, unwrapping wrappers & de-obfuscating quotes/backslashes.
pub fn parse_shell_commands(input: &str) -> Result<Vec<ExtractedCommand>, String> {
    let mut parser = Parser::new(Cursor::new(input.as_bytes()), &ParserOptions::default());
    let program = parser.parse_program().map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    visit_program(&program, &mut out)?;
    Ok(out)
}

fn visit_program(program: &Program, out: &mut Vec<ExtractedCommand>) -> Result<(), String> {
    for complete in &program.complete_commands {
        visit_compound_list(complete, out)?;
    }
    Ok(())
}

fn visit_compound_list(list: &CompoundList, out: &mut Vec<ExtractedCommand>) -> Result<(), String> {
    for item in &list.0 {
        visit_pipeline(&item.0.first, out)?;
        for extra in &item.0.additional {
            match extra {
                AndOr::And(p) | AndOr::Or(p) => visit_pipeline(p, out)?,
            }
        }
    }
    Ok(())
}

fn visit_pipeline(pipeline: &Pipeline, out: &mut Vec<ExtractedCommand>) -> Result<(), String> {
    for cmd in &pipeline.seq {
        visit_command(cmd, out)?;
    }
    Ok(())
}

fn visit_command(cmd: &Command, out: &mut Vec<ExtractedCommand>) -> Result<(), String> {
    match cmd {
        Command::Simple(simple) => visit_simple(simple, out),
        Command::Compound(compound, _) => visit_compound(compound, out),
        Command::Function(func) => visit_compound(&func.body.0, out),
    }
}

fn visit_compound(
    compound: &CompoundCommand,
    out: &mut Vec<ExtractedCommand>,
) -> Result<(), String> {
    match compound {
        CompoundCommand::BraceGroup(g) => visit_compound_list(&g.list, out),
        CompoundCommand::Subshell(s) => visit_compound_list(&s.list, out),
        CompoundCommand::ForClause(f) => visit_compound_list(&f.body.list, out),
        CompoundCommand::ArithmeticForClause(f) => visit_compound_list(&f.body.list, out),
        CompoundCommand::WhileClause(w) | CompoundCommand::UntilClause(w) => {
            visit_compound_list(&w.0, out)?;
            visit_compound_list(&w.1.list, out)
        }
        CompoundCommand::IfClause(i) => {
            visit_compound_list(&i.condition, out)?;
            visit_compound_list(&i.then, out)?;
            if let Some(elses) = &i.elses {
                for branch in elses {
                    if let Some(cond) = &branch.condition {
                        visit_compound_list(cond, out)?;
                    }
                    visit_compound_list(&branch.body, out)?;
                }
            }
            Ok(())
        }
        CompoundCommand::CaseClause(c) => {
            for case in &c.cases {
                if let Some(body) = &case.cmd {
                    visit_compound_list(body, out)?;
                }
            }
            Ok(())
        }
        CompoundCommand::Coprocess(c) => visit_command(&c.body, out),
        CompoundCommand::Arithmetic(_) | CompoundCommand::ExtendedTest(_) => Ok(()),
    }
}

fn visit_simple(simple: &SimpleCommand, out: &mut Vec<ExtractedCommand>) -> Result<(), String> {
    let mut words = Vec::new();
    if let Some(w) = &simple.word_or_name {
        words.push(decode_bash_word(&w.value));
        // Inspect command substitution inside words ($(...) or `...`)
        inspect_embedded_substitutions(&w.value, out)?;
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            match item {
                CommandPrefixOrSuffixItem::Word(w) => {
                    words.push(decode_bash_word(&w.value));
                    inspect_embedded_substitutions(&w.value, out)?;
                }
                CommandPrefixOrSuffixItem::ProcessSubstitution(_, subshell) => {
                    visit_compound_list(&subshell.list, out)?;
                }
                CommandPrefixOrSuffixItem::IoRedirect(_)
                | CommandPrefixOrSuffixItem::AssignmentWord(_, _) => {}
            }
        }
    }
    if words.is_empty() {
        return Ok(());
    }
    unwrap_and_push(&words, out, 0)
}

fn inspect_embedded_substitutions(
    raw: &str,
    out: &mut Vec<ExtractedCommand>,
) -> Result<(), String> {
    if let Some(start) = raw.find("$(")
        && let Some(end) = raw[start + 2..].rfind(')')
    {
        let inner = &raw[start + 2..start + 2 + end];
        if !inner.trim().is_empty() {
            let nested = parse_shell_commands(inner)?;
            out.extend(nested);
        }
    }
    Ok(())
}

fn unwrap_and_push(
    words: &[String],
    out: &mut Vec<ExtractedCommand>,
    depth: usize,
) -> Result<(), String> {
    if words.is_empty() || depth > 8 {
        return Ok(());
    }
    let prog = words[0].clone();
    let args = words[1..].to_vec();
    let base = basename(&prog).to_ascii_lowercase();

    // Unwrap shell `-c` invocations (`sh -c "..."`, `bash -lc "..."`, `zsh -c "..."`)
    if matches!(base.as_str(), "sh" | "bash" | "zsh" | "dash")
        && let Some(pos) = args
            .iter()
            .position(|a| a == "-c" || a == "-lc" || a == "-ec")
        && let Some(script) = args.get(pos + 1)
    {
        let nested = parse_shell_commands(script)?;
        out.extend(nested);
    }

    // Unwrap execution wrappers (`env`, `sudo`, `nohup`, `nice`, `command`, `timeout`, `xargs`)
    if matches!(
        base.as_str(),
        "env" | "sudo" | "nohup" | "nice" | "command" | "xargs"
    ) {
        let mut idx = 1;
        while idx < words.len() {
            let token = &words[idx];
            if token == "--" {
                idx += 1;
                break;
            }
            if token.starts_with('-') || (base == "env" && token.contains('=')) {
                idx += 1;
                continue;
            }
            break;
        }
        if idx < words.len() {
            unwrap_and_push(&words[idx..], out, depth + 1)?;
        }
    }

    // Unwrap `find ... -exec <cmd> ... \;`
    if base == "find"
        && let Some(pos) = args.iter().position(|a| a == "-exec" || a == "-execdir")
    {
        let exec_slice: Vec<String> = args[pos + 1..]
            .iter()
            .take_while(|a| a.as_str() != ";" && a.as_str() != "+")
            .cloned()
            .collect();
        if !exec_slice.is_empty() {
            unwrap_and_push(&exec_slice, out, depth + 1)?;
        }
    }

    out.push(ExtractedCommand {
        program: prog,
        args,
    });
    Ok(())
}

/// Decode single/double quotes and backslash escapes so `\r\m` or `'r''m'` resolves to `rm`.
fn decode_bash_word(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                out.push(c);
            }
            continue;
        }
        if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            } else {
                out.push(c);
            }
            continue;
        }
        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => {
                if let Some(next) = chars.next() {
                    out.push(next);
                }
            }
            '$' if chars.peek() == Some(&'\'') => {
                // ANSI-C quoting $'...'
                let _ = chars.next();
                while let Some(ac) = chars.next() {
                    if ac == '\'' {
                        break;
                    }
                    if ac == '\\' {
                        if let Some(esc) = chars.next() {
                            match esc {
                                'n' => out.push('\n'),
                                't' => out.push('\t'),
                                'r' => out.push('\r'),
                                other => out.push(other),
                            }
                        }
                    } else {
                        out.push(ac);
                    }
                }
            }
            other => out.push(other),
        }
    }
    out
}

fn is_dangerous_rm(args: &[String]) -> bool {
    let mut recursive = false;
    let mut dangerous_target = false;
    for arg in args {
        if arg.starts_with('-') && !arg.starts_with("--") {
            if arg.contains('r') || arg.contains('R') {
                recursive = true;
            }
        } else if arg == "--recursive" {
            recursive = true;
        } else if matches!(arg.as_str(), "/" | "/*" | "~" | "$HOME" | "..")
            || arg.starts_with("/etc")
            || arg.starts_with("/usr")
            || arg.starts_with("/System")
        {
            dangerous_target = true;
        }
    }
    recursive && dangerous_target
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}
