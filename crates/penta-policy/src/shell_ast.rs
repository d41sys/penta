//! Pure-Rust Bash AST command inspector powered by `brush-parser`.
//!
//! Uniformly inspects every shell invocation across pipelines, subshells, wrapper commands
//! (`env`, `sudo`, `xargs`, `sh -c`, `bash -c`, `find -exec`), and quote/backslash obfuscation.

use std::io::Cursor;

use brush_parser::ast::{
    AndOr, AssignmentValue, Command, CommandPrefixOrSuffixItem, CompoundCommand, CompoundList,
    IoFileRedirectTarget, IoRedirect, Pipeline, Program, SimpleCommand,
};
use brush_parser::{Parser, ParserOptions};

use crate::scope::{ActionRisk, PolicyDecision, ScopePolicy};

const MAX_AST_RECURSION_DEPTH: usize = 8;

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

const SHELL_INTERPRETERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "ash", "fish", "eval", "source", ".",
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
    ".ssh/",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    "169.254.169.254",
    "/proc/self/environ",
    "fd00:ec2::254",
    "metadata.google.internal",
    ".kube/config",
    ".docker/config.json",
];

/// Parsed simple command extracted from a full Bash AST (after unwrapping quotes, backslashes, and wrappers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedCommand {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Debug, Default)]
struct ParsedShellAst {
    commands: Vec<ExtractedCommand>,
    inspected_operands: Vec<String>,
    piped_shell_violations: Vec<String>,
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

    let ast = match parse_shell_ast(command_line, 0) {
        Ok(ast) => ast,
        Err(err) => {
            return PolicyDecision::Deny {
                reason: format!("unparseable shell command rejected (fail-closed): {err}"),
            };
        }
    };

    if let Some(violation) = ast.piped_shell_violations.first() {
        return PolicyDecision::Deny {
            reason: violation.clone(),
        };
    }

    for operand in &ast.inspected_operands {
        if let Some(sensitive) = matches_sensitive_path(operand) {
            return PolicyDecision::Deny {
                reason: format!(
                    "access to sensitive host path/endpoint '{sensitive}' via redirect/assignment is forbidden"
                ),
            };
        }
    }

    if ast.commands.is_empty() {
        return PolicyDecision::Deny {
            reason: "no executable command parsed (fail-closed)".to_string(),
        };
    }

    let mut highest_risk = ActionRisk::Passive;
    let mut approval_reasons = Vec::new();

    for cmd in &ast.commands {
        let base = basename(&cmd.program).to_ascii_lowercase();
        let joined_args = cmd.args.join(" ");

        if DENIED_BINARIES.contains(&base.as_str()) {
            return PolicyDecision::Deny {
                reason: format!("destructive command '{base}' is forbidden by policy"),
            };
        }

        if base == "eval" {
            return PolicyDecision::Deny {
                reason: "dynamic shell evaluation via 'eval' is forbidden by policy".to_string(),
            };
        }

        if base == "source" || base == "." {
            return PolicyDecision::Deny {
                reason: format!(
                    "sourcing uninspected shell script via '{base}' is forbidden by policy"
                ),
            };
        }

        if base == "rm" && is_dangerous_rm(&cmd.args) {
            return PolicyDecision::Deny {
                reason: "recursive/root `rm` is forbidden by policy".to_string(),
            };
        }

        if let Some(sensitive) =
            matches_sensitive_path(&cmd.program).or_else(|| matches_sensitive_path(&joined_args))
        {
            return PolicyDecision::Deny {
                reason: format!(
                    "access to sensitive host path/endpoint '{sensitive}' is forbidden"
                ),
            };
        }

        if let Some(decision) = inspect_interpreter_oneliner(&base, &cmd.args, passive_only_lock) {
            match decision {
                PolicyDecision::Deny { reason } => return PolicyDecision::Deny { reason },
                PolicyDecision::RequireApproval { reason } => {
                    highest_risk = ActionRisk::Intrusive;
                    approval_reasons.push(reason);
                }
                PolicyDecision::Allow => {}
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

fn matches_sensitive_path(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    SENSITIVE_PATHS
        .iter()
        .copied()
        .find(|sensitive| lower.contains(sensitive))
}

fn inspect_interpreter_oneliner(
    base: &str,
    args: &[String],
    passive_only_lock: bool,
) -> Option<PolicyDecision> {
    match base {
        "python" | "python2" | "python3" | "pypy" | "pypy3" => {
            let code = extract_inline_flag_code(args, &["-c"], &[])?;
            let lower = code.to_ascii_lowercase();
            const PY_DANGEROUS: &[&str] = &[
                "os.system",
                "os.popen",
                "os.exec",
                "os.spawn",
                "subprocess",
                "pty.spawn",
                "shutil.rmtree",
                "socket.",
                "__import__",
                "importlib",
                "ctypes",
                "eval(",
                "exec(",
                "open(",
            ];
            if PY_DANGEROUS.iter().any(|pat| lower.contains(pat)) {
                return Some(PolicyDecision::Deny {
                    reason: format!("dangerous {base} inline execution denied by policy"),
                });
            }
            Some(gate_inline_interpreter(base, passive_only_lock))
        }
        "perl" => {
            let code = extract_inline_flag_code(args, &["-e", "-E"], &['e', 'E'])?;
            let lower = code.to_ascii_lowercase();
            const PERL_DANGEROUS: &[&str] = &[
                "system", "exec", "qx", "`", "open(", "socket", "unlink", "rmdir",
            ];
            if PERL_DANGEROUS.iter().any(|pat| lower.contains(pat)) {
                return Some(PolicyDecision::Deny {
                    reason: "dangerous perl inline execution denied by policy".to_string(),
                });
            }
            Some(gate_inline_interpreter(base, passive_only_lock))
        }
        "ruby" => {
            let code = extract_inline_flag_code(args, &["-e"], &[])?;
            let lower = code.to_ascii_lowercase();
            const RUBY_DANGEROUS: &[&str] = &[
                "system",
                "exec",
                "`",
                "%x",
                "open3",
                "io.popen",
                "file.read",
                "file.delete",
                "socket",
                "eval(",
            ];
            if RUBY_DANGEROUS.iter().any(|pat| lower.contains(pat)) {
                return Some(PolicyDecision::Deny {
                    reason: "dangerous ruby inline execution denied by policy".to_string(),
                });
            }
            Some(gate_inline_interpreter(base, passive_only_lock))
        }
        "node" | "nodejs" | "deno" | "bun" => {
            let code = extract_inline_flag_code(args, &["-e", "--eval", "-p", "--print"], &[])?;
            let lower = code.to_ascii_lowercase();
            const JS_DANGEROUS: &[&str] = &[
                "child_process",
                "execsync",
                "execfile",
                "exec(",
                "spawn",
                "deno.command",
                "bun.spawn",
                "fs.readfile",
                "fs.writefile",
                "fs.rm",
                "eval(",
            ];
            if JS_DANGEROUS.iter().any(|pat| lower.contains(pat)) {
                return Some(PolicyDecision::Deny {
                    reason: format!("dangerous {base} inline execution denied by policy"),
                });
            }
            Some(gate_inline_interpreter(base, passive_only_lock))
        }
        "php" => {
            let code = extract_inline_flag_code(args, &["-r"], &[])?;
            let lower = code.to_ascii_lowercase();
            const PHP_DANGEROUS: &[&str] = &[
                "system(",
                "exec(",
                "shell_exec",
                "passthru",
                "popen(",
                "proc_open",
                "file_get_contents",
                "eval(",
            ];
            if PHP_DANGEROUS.iter().any(|pat| lower.contains(pat)) {
                return Some(PolicyDecision::Deny {
                    reason: "dangerous php inline execution denied by policy".to_string(),
                });
            }
            Some(gate_inline_interpreter(base, passive_only_lock))
        }
        "awk" | "gawk" | "mawk" | "nawk" => {
            let joined = args.join(" ").to_ascii_lowercase();
            if joined.contains("system(")
                || joined.contains("| getline")
                || joined.contains("|\"")
                || joined.contains("getline <")
            {
                return Some(PolicyDecision::Deny {
                    reason: format!(
                        "shell command execution inside '{base}' program is forbidden by policy"
                    ),
                });
            }
            None
        }
        _ => None,
    }
}

fn gate_inline_interpreter(base: &str, passive_only_lock: bool) -> PolicyDecision {
    if passive_only_lock {
        PolicyDecision::Deny {
            reason: format!(
                "passive_only_lock is active (NIST SP 800-82 safety lock): inline '{base}' execution denied"
            ),
        }
    } else {
        PolicyDecision::RequireApproval {
            reason: format!("inline '{base}' code execution requires operator approval"),
        }
    }
}

fn extract_inline_flag_code(
    args: &[String],
    flags: &[&str],
    short_cluster_chars: &[char],
) -> Option<String> {
    let mut snippets = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if flags.contains(&arg.as_str()) {
            if let Some(code) = args.get(i + 1) {
                snippets.push(code.clone());
                i += 2;
                continue;
            }
            snippets.push(String::new());
            i += 1;
            continue;
        }
        let mut matched_prefix = false;
        for flag in flags {
            if let Some(rest) = arg.strip_prefix(&format!("{flag}=")) {
                snippets.push(rest.to_string());
                matched_prefix = true;
                break;
            }
            if flag.len() == 2 && flag.starts_with('-') && arg.starts_with(flag) && arg.len() > 2 {
                snippets.push(arg[2..].to_string());
                matched_prefix = true;
                break;
            }
        }
        if matched_prefix {
            i += 1;
            continue;
        }
        if !short_cluster_chars.is_empty()
            && arg.starts_with('-')
            && !arg.starts_with("--")
            && arg[1..].chars().any(|c| short_cluster_chars.contains(&c))
        {
            if let Some(code) = args.get(i + 1) {
                snippets.push(code.clone());
                i += 2;
                continue;
            }
            snippets.push(String::new());
        }
        i += 1;
    }
    if snippets.is_empty() {
        None
    } else {
        Some(snippets.join("\n"))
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
    Ok(parse_shell_ast(input, 0)?.commands)
}

fn parse_shell_ast(input: &str, depth: usize) -> Result<ParsedShellAst, String> {
    let mut ctx = ParsedShellAst::default();
    parse_shell_ast_into(input, &mut ctx, depth)?;
    Ok(ctx)
}

fn parse_shell_ast_into(input: &str, ctx: &mut ParsedShellAst, depth: usize) -> Result<(), String> {
    if depth > MAX_AST_RECURSION_DEPTH {
        return Err("shell AST nesting depth limit exceeded".to_string());
    }
    let mut parser = Parser::new(Cursor::new(input.as_bytes()), &ParserOptions::default());
    let program = parser.parse_program().map_err(|e| e.to_string())?;
    visit_program(&program, ctx, depth)
}

fn visit_program(program: &Program, ctx: &mut ParsedShellAst, depth: usize) -> Result<(), String> {
    for complete in &program.complete_commands {
        visit_compound_list(complete, ctx, depth)?;
    }
    Ok(())
}

fn visit_compound_list(
    list: &CompoundList,
    ctx: &mut ParsedShellAst,
    depth: usize,
) -> Result<(), String> {
    for item in &list.0 {
        visit_pipeline(&item.0.first, ctx, depth)?;
        for extra in &item.0.additional {
            match extra {
                AndOr::And(p) | AndOr::Or(p) => visit_pipeline(p, ctx, depth)?,
            }
        }
    }
    Ok(())
}

fn visit_pipeline(
    pipeline: &Pipeline,
    ctx: &mut ParsedShellAst,
    depth: usize,
) -> Result<(), String> {
    for (idx, cmd) in pipeline.seq.iter().enumerate() {
        let start_len = ctx.commands.len();
        visit_command(cmd, ctx, depth)?;
        if idx >= 1 {
            for stage_cmd in &ctx.commands[start_len..] {
                let base = basename(&stage_cmd.program).to_ascii_lowercase();
                if SHELL_INTERPRETERS.contains(&base.as_str()) {
                    ctx.piped_shell_violations.push(format!(
                        "piped execution into shell interpreter '{base}' is forbidden by policy"
                    ));
                }
            }
        }
    }
    Ok(())
}

fn visit_command(cmd: &Command, ctx: &mut ParsedShellAst, depth: usize) -> Result<(), String> {
    match cmd {
        Command::Simple(simple) => visit_simple(simple, ctx, depth),
        Command::Compound(compound, redirects) => {
            visit_compound(compound, ctx, depth)?;
            if let Some(redir_list) = redirects {
                for redir in &redir_list.0 {
                    visit_io_redirect(redir, ctx, depth)?;
                }
            }
            Ok(())
        }
        Command::Function(func) => {
            visit_compound(&func.body.0, ctx, depth)?;
            if let Some(redir_list) = &func.body.1 {
                for redir in &redir_list.0 {
                    visit_io_redirect(redir, ctx, depth)?;
                }
            }
            Ok(())
        }
    }
}

fn visit_compound(
    compound: &CompoundCommand,
    ctx: &mut ParsedShellAst,
    depth: usize,
) -> Result<(), String> {
    match compound {
        CompoundCommand::BraceGroup(g) => visit_compound_list(&g.list, ctx, depth),
        CompoundCommand::Subshell(s) => visit_compound_list(&s.list, ctx, depth),
        CompoundCommand::ForClause(f) => visit_compound_list(&f.body.list, ctx, depth),
        CompoundCommand::ArithmeticForClause(f) => visit_compound_list(&f.body.list, ctx, depth),
        CompoundCommand::WhileClause(w) | CompoundCommand::UntilClause(w) => {
            visit_compound_list(&w.0, ctx, depth)?;
            visit_compound_list(&w.1.list, ctx, depth)
        }
        CompoundCommand::IfClause(i) => {
            visit_compound_list(&i.condition, ctx, depth)?;
            visit_compound_list(&i.then, ctx, depth)?;
            if let Some(elses) = &i.elses {
                for branch in elses {
                    if let Some(cond) = &branch.condition {
                        visit_compound_list(cond, ctx, depth)?;
                    }
                    visit_compound_list(&branch.body, ctx, depth)?;
                }
            }
            Ok(())
        }
        CompoundCommand::CaseClause(c) => {
            for case in &c.cases {
                if let Some(body) = &case.cmd {
                    visit_compound_list(body, ctx, depth)?;
                }
            }
            Ok(())
        }
        CompoundCommand::Coprocess(c) => visit_command(&c.body, ctx, depth),
        CompoundCommand::Arithmetic(_) | CompoundCommand::ExtendedTest(_) => Ok(()),
    }
}

fn visit_simple(
    simple: &SimpleCommand,
    ctx: &mut ParsedShellAst,
    depth: usize,
) -> Result<(), String> {
    let mut words = Vec::new();
    if let Some(prefix) = &simple.prefix {
        for item in &prefix.0 {
            visit_prefix_or_suffix_item(item, &mut words, ctx, depth)?;
        }
    }
    if let Some(w) = &simple.word_or_name {
        words.push(decode_bash_word(&w.value));
        inspect_embedded_substitutions(&w.value, ctx, depth)?;
    }
    if let Some(suffix) = &simple.suffix {
        for item in &suffix.0 {
            visit_prefix_or_suffix_item(item, &mut words, ctx, depth)?;
        }
    }
    if words.is_empty() {
        return Ok(());
    }
    unwrap_and_push(&words, ctx, depth)
}

fn visit_prefix_or_suffix_item(
    item: &CommandPrefixOrSuffixItem,
    words: &mut Vec<String>,
    ctx: &mut ParsedShellAst,
    depth: usize,
) -> Result<(), String> {
    match item {
        CommandPrefixOrSuffixItem::Word(w) => {
            words.push(decode_bash_word(&w.value));
            inspect_embedded_substitutions(&w.value, ctx, depth)?;
        }
        CommandPrefixOrSuffixItem::ProcessSubstitution(_, subshell) => {
            visit_compound_list(&subshell.list, ctx, depth)?;
        }
        CommandPrefixOrSuffixItem::IoRedirect(redir) => {
            visit_io_redirect(redir, ctx, depth)?;
        }
        CommandPrefixOrSuffixItem::AssignmentWord(assignment, raw_word) => {
            ctx.inspected_operands
                .push(decode_bash_word(&raw_word.value));
            match &assignment.value {
                AssignmentValue::Scalar(w) => {
                    ctx.inspected_operands.push(decode_bash_word(&w.value));
                    inspect_embedded_substitutions(&w.value, ctx, depth)?;
                }
                AssignmentValue::Array(elems) => {
                    for (k, v) in elems {
                        if let Some(kw) = k {
                            ctx.inspected_operands.push(decode_bash_word(&kw.value));
                            inspect_embedded_substitutions(&kw.value, ctx, depth)?;
                        }
                        ctx.inspected_operands.push(decode_bash_word(&v.value));
                        inspect_embedded_substitutions(&v.value, ctx, depth)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn visit_io_redirect(
    redir: &IoRedirect,
    ctx: &mut ParsedShellAst,
    depth: usize,
) -> Result<(), String> {
    match redir {
        IoRedirect::File(_, _, target) => match target {
            IoFileRedirectTarget::Filename(w) | IoFileRedirectTarget::Duplicate(w) => {
                ctx.inspected_operands.push(decode_bash_word(&w.value));
                inspect_embedded_substitutions(&w.value, ctx, depth)?;
            }
            IoFileRedirectTarget::ProcessSubstitution(_, subshell) => {
                visit_compound_list(&subshell.list, ctx, depth)?;
            }
            IoFileRedirectTarget::Fd(_) => {}
        },
        IoRedirect::HereString(_, w) | IoRedirect::OutputAndError(w, _) => {
            ctx.inspected_operands.push(decode_bash_word(&w.value));
            inspect_embedded_substitutions(&w.value, ctx, depth)?;
        }
        IoRedirect::HereDocument(_, doc) => {
            ctx.inspected_operands
                .push(decode_bash_word(&doc.doc.value));
            if doc.requires_expansion {
                inspect_embedded_substitutions(&doc.doc.value, ctx, depth)?;
            }
        }
    }
    Ok(())
}

/// Balanced scanner for ALL `$(...)` and backtick `` `...` `` command substitutions inside a word.
fn inspect_embedded_substitutions(
    raw: &str,
    ctx: &mut ParsedShellAst,
    depth: usize,
) -> Result<(), String> {
    if depth > MAX_AST_RECURSION_DEPTH {
        return Err("shell command substitution nesting exceeds limit".to_string());
    }
    let bytes = raw.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if !in_double && b == b'$' && bytes.get(i + 1) == Some(&b'\'') {
            // Skip ANSI-C quoted literal $'...' (no command substitution inside)
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'\'' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' {
            in_double = !in_double;
            i += 1;
            continue;
        }
        if !in_double && b == b'\'' {
            in_single = true;
            i += 1;
            continue;
        }
        if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
            let (inner, next_idx) = scan_balanced_dollar_paren(raw, i)?;
            let is_arithmetic =
                raw[i..].starts_with("$((") && inner.starts_with('(') && inner.ends_with(')');
            if is_arithmetic {
                inspect_embedded_substitutions(&inner[1..inner.len() - 1], ctx, depth + 1)?;
            } else if !inner.trim().is_empty() {
                parse_shell_ast_into(inner, ctx, depth + 1)?;
            }
            i = next_idx;
            continue;
        }
        if b == b'`' {
            let (inner, next_idx) = scan_backtick(raw, i, in_double)?;
            if !inner.trim().is_empty() {
                parse_shell_ast_into(&inner, ctx, depth + 1)?;
            }
            i = next_idx;
            continue;
        }
        i += 1;
    }
    Ok(())
}

fn scan_balanced_dollar_paren(raw: &str, start: usize) -> Result<(&str, usize), String> {
    let bytes = raw.as_bytes();
    let mut i = start + 2;
    let mut paren_depth: usize = 1;
    let mut inner_single = false;
    let mut inner_double = false;

    while i < bytes.len() {
        let b = bytes[i];
        if inner_single {
            if b == b'\'' {
                inner_single = false;
            }
            i += 1;
            continue;
        }
        if b == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if b == b'"' {
            inner_double = !inner_double;
            i += 1;
            continue;
        }
        if !inner_double && b == b'\'' {
            inner_single = true;
            i += 1;
            continue;
        }
        if !inner_double {
            if b == b'(' {
                paren_depth += 1;
            } else if b == b')' {
                paren_depth -= 1;
                if paren_depth == 0 {
                    return Ok((&raw[start + 2..i], i + 1));
                }
            }
        }
        i += 1;
    }
    Err("unterminated $(...) command substitution".to_string())
}

fn scan_backtick(raw: &str, start: usize, in_double: bool) -> Result<(String, usize), String> {
    let mut out = String::new();
    let mut chars = raw[start + 1..].char_indices().peekable();
    while let Some((rel_idx, c)) = chars.next() {
        if c == '\\' {
            if let Some((_, next_c)) = chars.peek().copied() {
                let unescape = matches!(next_c, '\\' | '$' | '`') || (in_double && next_c == '"');
                if unescape {
                    let _ = chars.next();
                    out.push(next_c);
                    continue;
                }
            }
            out.push(c);
        } else if c == '`' {
            return Ok((out, start + 1 + rel_idx + 1));
        } else {
            out.push(c);
        }
    }
    Err("unterminated backtick command substitution".to_string())
}

fn unwrap_and_push(words: &[String], ctx: &mut ParsedShellAst, depth: usize) -> Result<(), String> {
    if words.is_empty() || depth > MAX_AST_RECURSION_DEPTH {
        return Ok(());
    }
    let prog = words[0].clone();
    let args = words[1..].to_vec();
    let base = basename(&prog).to_ascii_lowercase();

    // Unwrap shell `-c` invocations (including combined flags like `sh -xc` and `bash -euo pipefail -c`)
    if matches!(
        base.as_str(),
        "sh" | "bash" | "zsh" | "dash" | "ksh" | "ash"
    ) && let Some(script) = extract_shell_c_script(&args)
    {
        parse_shell_ast_into(script, ctx, depth + 1)?;
    }

    // Unwrap `eval` arguments so inner payloads are also extracted
    if base == "eval" {
        let start = usize::from(args.first().map(String::as_str) == Some("--"));
        let joined = args[start..].join(" ");
        if !joined.trim().is_empty() {
            parse_shell_ast_into(&joined, ctx, depth + 1)?;
        }
    }

    // Unwrap `su -c <script>` / `su --command <script>`
    if base == "su"
        && let Some(script) = extract_inline_flag_code(&args, &["-c", "--command"], &[])
        && !script.trim().is_empty()
    {
        parse_shell_ast_into(&script, ctx, depth + 1)?;
    }

    // Unwrap `env -S <cmd>` split-string payloads as well as standard `env` wrappers
    if base == "env"
        && let Some(split_script) = extract_inline_flag_code(&args, &["-S", "--split-string"], &[])
        && !split_script.trim().is_empty()
    {
        parse_shell_ast_into(&split_script, ctx, depth + 1)?;
    }

    // Unwrap execution wrappers & flag-taking wrappers
    let wrapped_idx = match base.as_str() {
        "env" => Some(skip_wrapper_options(
            words,
            &[
                "-u",
                "--unset",
                "-C",
                "--chdir",
                "-P",
                "-S",
                "--split-string",
            ],
            true,
            0,
        )),
        "sudo" => Some(skip_wrapper_options(
            words,
            &[
                "-u",
                "-g",
                "-C",
                "-D",
                "-h",
                "-p",
                "-r",
                "-t",
                "-T",
                "-U",
                "-R",
                "--user",
                "--group",
                "--close-from",
                "--chdir",
                "--host",
                "--prompt",
                "--role",
                "--type",
                "--command-timeout",
                "--other-user",
                "--chroot",
            ],
            false,
            0,
        )),
        "doas" => Some(skip_wrapper_options(words, &["-u", "-C"], false, 0)),
        "nice" => Some(skip_wrapper_options(
            words,
            &["-n", "--adjustment"],
            false,
            0,
        )),
        "timeout" => Some(skip_wrapper_options(
            words,
            &["-k", "-s", "--kill-after", "--signal"],
            false,
            1,
        )),
        "xargs" => Some(skip_wrapper_options(
            words,
            &[
                "-I",
                "-L",
                "-n",
                "-P",
                "-s",
                "-d",
                "-E",
                "-a",
                "-J",
                "-R",
                "-S",
                "--replace",
                "--max-lines",
                "--max-args",
                "--max-procs",
                "--max-chars",
                "--delimiter",
                "--eof",
                "--arg-file",
            ],
            false,
            0,
        )),
        "exec" => Some(skip_wrapper_options(words, &["-a"], false, 0)),
        "stdbuf" => Some(skip_wrapper_options(
            words,
            &["-i", "-o", "-e", "--input", "--output", "--error"],
            false,
            0,
        )),
        "nohup" | "command" | "setsid" | "time" | "builtin" => {
            Some(skip_wrapper_options(words, &[], false, 0))
        }
        _ => None,
    };

    if let Some(idx) = wrapped_idx
        && idx < words.len()
    {
        unwrap_and_push(&words[idx..], ctx, depth + 1)?;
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
            unwrap_and_push(&exec_slice, ctx, depth + 1)?;
        }
    }

    ctx.commands.push(ExtractedCommand {
        program: prog,
        args,
    });
    Ok(())
}

fn extract_shell_c_script(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if arg == "-o" || arg == "+o" {
            i += 2;
            continue;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
            let mut has_c = false;
            let mut takes_opt_arg = false;
            for ch in arg[1..].chars() {
                if ch == 'c' {
                    has_c = true;
                } else if ch == 'o' {
                    takes_opt_arg = true;
                }
            }
            if has_c {
                let script_idx = if takes_opt_arg { i + 2 } else { i + 1 };
                return args.get(script_idx).map(String::as_str);
            }
            if takes_opt_arg {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        if arg.starts_with('+') && arg.len() > 1 {
            i += 1;
            continue;
        }
        if arg.starts_with("--") {
            i += 1;
            continue;
        }
        break;
    }
    None
}

fn skip_wrapper_options(
    words: &[String],
    value_flags: &[&str],
    skip_env_assignments: bool,
    positional_prefix_args: usize,
) -> usize {
    let mut idx = 1;
    while idx < words.len() {
        let token = &words[idx];
        if token == "--" {
            idx += 1;
            break;
        }
        if value_flags.contains(&token.as_str()) {
            idx = (idx + 2).min(words.len());
            continue;
        }
        if token.starts_with('-') && !token.starts_with("--") && token.len() > 2 {
            // Handle POSIX combined short flags like `sudo -Eu root` or `xargs -0I {}`
            // vs attached values like `stdbuf -o0` or `sudo -uroot`.
            let short = &token[1..];
            let mut consumes_next = false;
            for (byte_idx, ch) in short.char_indices() {
                let single_flag = format!("-{ch}");
                if value_flags.contains(&single_flag.as_str()) {
                    let remainder = &short[byte_idx + ch.len_utf8()..];
                    consumes_next = remainder.is_empty();
                    break;
                }
            }
            idx = (idx + if consumes_next { 2 } else { 1 }).min(words.len());
            continue;
        }
        if token.starts_with('-') || (skip_env_assignments && token.contains('=')) {
            idx += 1;
            continue;
        }
        break;
    }
    (idx + positional_prefix_args).min(words.len())
}

/// Decode single/double quotes, backslash escapes, and ANSI-C `$'...'` hex/unicode/octal escapes
/// so `\r\m`, `'r''m'`, `$'\x72\x6d'`, `$'\u0072\u006d'`, or `$'\0162\0155'` resolves to `rm`.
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
                let _ = chars.next();
                decode_ansi_c_escapes(&mut chars, &mut out);
            }
            other => out.push(other),
        }
    }
    out
}

fn decode_ansi_c_escapes(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, out: &mut String) {
    while let Some(ac) = chars.next() {
        if ac == '\'' {
            break;
        }
        if ac != '\\' {
            out.push(ac);
            continue;
        }
        let Some(esc) = chars.next() else {
            break;
        };
        match esc {
            'a' => out.push('\x07'),
            'b' => out.push('\x08'),
            'e' | 'E' => out.push('\x1b'),
            'f' => out.push('\x0c'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'v' => out.push('\x0b'),
            'x' => {
                let hex = take_radix_digits(chars, 2, 16);
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    out.push(char::from(byte));
                }
            }
            'u' => {
                let hex = take_radix_digits(chars, 4, 16);
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            'U' => {
                let hex = take_radix_digits(chars, 8, 16);
                if let Ok(code) = u32::from_str_radix(&hex, 16)
                    && let Some(ch) = char::from_u32(code)
                {
                    out.push(ch);
                }
            }
            '0'..='7' => {
                let mut oct = String::with_capacity(4);
                oct.push(esc);
                // Support both POSIX `\NNN` (up to 3 octal digits) and `\0NNN` (leading 0 + up to 3 octal digits)
                let extra = if esc == '0' { 3 } else { 2 };
                oct.push_str(&take_radix_digits(chars, extra, 8));
                if let Ok(val) = u32::from_str_radix(&oct, 8)
                    && let Ok(byte) = u8::try_from(val)
                {
                    out.push(char::from(byte));
                }
            }
            other => out.push(other),
        }
    }
}

fn take_radix_digits(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    max_digits: usize,
    radix: u32,
) -> String {
    let mut digits = String::with_capacity(max_digits);
    for _ in 0..max_digits {
        if let Some(&next) = chars.peek()
            && next.is_digit(radix)
        {
            digits.push(next);
            let _ = chars.next();
        } else {
            break;
        }
    }
    digits
}

fn normalize_rm_target(raw: &str) -> String {
    let mut collapsed = String::with_capacity(raw.len());
    let mut prev_slash = false;
    for ch in raw.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if collapsed.len() > 1 {
        collapsed.trim_end_matches('/').to_string()
    } else {
        collapsed
    }
}

fn is_dangerous_rm(args: &[String]) -> bool {
    let mut recursive = false;
    let mut dangerous_target = false;
    let mut after_double_dash = false;
    for arg in args {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') && !arg.starts_with("--") {
            if arg.contains('r') || arg.contains('R') {
                recursive = true;
            }
            continue;
        }
        if !after_double_dash && arg == "--recursive" {
            recursive = true;
            continue;
        }
        if !after_double_dash && arg == "--no-preserve-root" {
            dangerous_target = true;
            continue;
        }
        let norm = normalize_rm_target(arg);
        if matches!(
            norm.as_str(),
            "/" | "/*" | "~" | "$HOME" | "${HOME}" | "." | "./." | ".." | "../."
        ) || matches!(
            norm.as_str(),
            "/etc"
                | "/usr"
                | "/System"
                | "/var"
                | "/home"
                | "/Users"
                | "/root"
                | "/bin"
                | "/sbin"
                | "/lib"
                | "/boot"
                | "/dev"
                | "/proc"
                | "/sys"
        ) || norm.starts_with("/etc/")
            || norm.starts_with("/usr/")
            || norm.starts_with("/System/")
            || norm.starts_with("/var/")
            || norm.starts_with("/home/")
            || norm.starts_with("/Users/")
            || norm.starts_with("/root/")
        {
            dangerous_target = true;
        }
    }
    recursive && dangerous_target
}

fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ansi_c_decoder_handles_hex_unicode_and_octal() {
        assert_eq!(decode_bash_word(r"$'\x72\x6d'"), "rm");
        assert_eq!(decode_bash_word(r"$'\u0072\u006d'"), "rm");
        assert_eq!(decode_bash_word(r"$'\162\155'"), "rm");
        assert_eq!(decode_bash_word(r"$'\0162\0155'"), "rm");
    }

    #[test]
    fn shell_ast_handles_combined_wrappers_redirects_and_benign_commands() {
        for denied in [
            "sudo -Eu root rm -rf /",
            "echo / | xargs -0I {} rm -rf /",
            r#"su -c "rm -rf /""#,
            "source /tmp/evil.sh",
            ". /tmp/evil.sh",
            "{ echo x; } >/etc/sudoers",
            "echo $(( $(cat /etc/shadow) + 1 ))",
            "X=/etc/shadow echo ok",
        ] {
            assert!(
                matches!(evaluate_shell_command(denied), PolicyDecision::Deny { .. }),
                "expected Deny for `{denied}`"
            );
        }

        // Benign commands remain allowed
        for allowed in [
            "echo $((1 + 2))",
            "awk '{print $1}' /tmp/log.txt",
            "rm -rf /tmp/penta-ephemeral-test",
            "X=1 curl -sI http://127.0.0.1:3000 | grep Server",
        ] {
            assert_eq!(
                evaluate_shell_command(allowed),
                PolicyDecision::Allow,
                "expected Allow for `{allowed}`"
            );
        }

        // Benign inline interpreter one-liner is gated (RequireApproval when unlocked, Deny when locked)
        let unlocked = ScopePolicy::new(vec!["127.0.0.1".to_string()], vec![], true);
        let locked = unlocked.clone().with_passive_only_lock(true);
        assert!(matches!(
            evaluate_shell_command_with_policy(r#"python3 -c "print(1+1)""#, &unlocked),
            PolicyDecision::RequireApproval { .. }
        ));
        assert!(matches!(
            evaluate_shell_command_with_policy(r#"python3 -c "print(1+1)""#, &locked),
            PolicyDecision::Deny { .. }
        ));
    }
}
