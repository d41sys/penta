//! The command gate: what the shell's hook asks Penta before it runs a line, and the checks Penta
//! makes on the way (see `session.rs` for the exchange itself).
//!
//! The hook sends the line exactly as the shell is about to run it (history expansion done)
//! plus the definitions of any alias the line uses. [`CheckedLine::texts`] then yields every
//! text the shell could end up running: the line, and the line with its aliases expanded. The
//! gate must allow all of them.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use policy::{
    PolicyDecision, evaluate_shell_command, is_invisible_format_char, is_presentation_selector,
};
use serde::Deserialize;

/// Longest command line the gate takes; the hook refuses longer ones itself.
pub const MAX_LINE_BYTES: usize = 32 * 1024;
const MAX_ALIAS_DEPTH: usize = 8;
const MAX_EXPANDED_BYTES: usize = 4 * MAX_LINE_BYTES;

/// What the gate says about a command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    /// Not run. The reason is shown to the user.
    Refuse(String),
}

/// Decides whether a shell may run a command line. Called on the session's reader thread, one
/// call at a time, for the line and for each alias-expanded form of it; any refusal refuses the
/// line. It may block (to ask the operator) for up to the session's `gate_wait`.
pub trait CommandGate: Send + Sync {
    fn decide(&self, command: &str) -> Verdict;
}

/// The gate a session without its own uses: `policy::evaluate_shell_command`, where a
/// command that needs approval is refused (nobody is there to approve it).
#[derive(Debug, Default, Clone, Copy)]
pub struct PolicyGate;

impl CommandGate for PolicyGate {
    fn decide(&self, command: &str) -> Verdict {
        match evaluate_shell_command(command) {
            PolicyDecision::Allow => Verdict::Allow,
            PolicyDecision::RequireApproval { reason } => {
                Verdict::Refuse(format!("needs approval: {reason}"))
            }
            PolicyDecision::Deny { reason } => {
                Verdict::Refuse(format!("blocked by policy: {reason}"))
            }
        }
    }
}

pub(crate) fn default_gate() -> Arc<dyn CommandGate> {
    Arc::new(PolicyGate)
}

/// How long the gate may take by default (the operator may be asked).
pub const DEFAULT_GATE_WAIT: Duration = Duration::from_secs(20);

/// A line is refused outright when it holds something no shell input should: a control
/// character other than tab and newline, a Unicode line separator, an invisible format
/// character. The parser the gate uses and the shell would read such a line differently.
pub(crate) fn validate_line(line: &str) -> Result<(), String> {
    if line.trim().is_empty() {
        return Err("empty command".to_string());
    }
    if line.len() > MAX_LINE_BYTES {
        return Err(format!(
            "the command is longer than {} KiB, too long to check",
            MAX_LINE_BYTES / 1024
        ));
    }
    let mut chars = line.chars().peekable();
    let mut prev = None;
    while let Some(c) = chars.next() {
        let bad = (c.is_control() && c != '\t' && c != '\n')
            || matches!(c, '\u{2028}' | '\u{2029}')
            || is_invisible_format_char(c)
                && !is_presentation_selector(prev, c, chars.peek().copied());
        prev = Some(c);
        if bad {
            return Err(format!(
                "the command holds the invisible or control character U+{:04X}",
                u32::from(c)
            ));
        }
    }
    Ok(())
}

/// Does the line open a here-document (`<<WORD`, `<<-WORD`, `<<'WORD'`)? Not `<<<` and not a
/// shift (`1<<2`). bash keeps only the first line of a typed here-document in its history, so
/// its body cannot be read back and checked.
pub(crate) fn opens_here_document(line: &str) -> bool {
    let b = line.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'<' && b[i + 1] == b'<' {
            let after_run = b[i..].iter().take_while(|c| **c == b'<').count();
            if after_run == 2 && (i == 0 || b[i - 1] != b'<') {
                let mut j = i + 2;
                if b.get(j) == Some(&b'-') {
                    j += 1;
                }
                while matches!(b.get(j), Some(b' ' | b'\t')) {
                    j += 1;
                }
                if b.get(j).is_some_and(|c| {
                    matches!(c, b'\'' | b'"' | b'\\' | b'_') || c.is_ascii_alphabetic()
                }) {
                    return true;
                }
            }
            i += after_run;
        } else {
            i += 1;
        }
    }
    false
}

/// The hook's request: the line and the alias definitions its words may use.
#[derive(Debug, Deserialize, Default)]
pub(crate) struct CheckedLine {
    pub line: String,
    /// Aliases that apply to the first word of a command.
    #[serde(default)]
    pub aliases: HashMap<String, String>,
    /// zsh global aliases: they apply to any word.
    #[serde(default)]
    pub galiases: HashMap<String, String>,
    /// zsh suffix aliases: `file.ext` as a command runs `<body> file.ext`.
    #[serde(default)]
    pub saliases: HashMap<String, String>,
    /// The hook stopped looking up aliases after its word limit.
    #[serde(default)]
    pub truncated: bool,
}

impl CheckedLine {
    /// Every text the shell may run for this line: the line itself, then (if different) the
    /// line with aliases expanded.
    pub fn texts(&self) -> Result<Vec<String>, String> {
        validate_line(&self.line)?;
        if self.truncated {
            return Err("the line has too many words to look up their aliases".to_string());
        }
        let mut texts = vec![self.line.clone()];
        for body in self
            .aliases
            .values()
            .chain(self.galiases.values())
            .chain(self.saliases.values())
        {
            validate_line(body).map_err(|why| format!("an alias used here: {why}"))?;
        }
        let expanded = expand_aliases(&self.line, self);
        if expanded.len() > MAX_EXPANDED_BYTES {
            return Err("the aliases expand to something too long to check".to_string());
        }
        if expanded != self.line {
            texts.push(expanded);
        }
        if texts.iter().any(|t| changes_the_hook(t)) {
            return Err(HOOK_REFUSAL.to_string());
        }
        if texts.iter().any(|t| names_built_at_run_time(t)) {
            return Err(UNRESOLVED_REFUSAL.to_string());
        }
        Ok(texts)
    }
}

/// Words that leave the next word in command position.
const COMMAND_PREFIX_WORDS: &[&str] = &[
    "{", "!", "if", "then", "else", "elif", "do", "while", "until", "time", "coproc",
];

/// `line` with the aliases a shell would expand written out. Expansion is textual and generous:
/// it expands the first word of every command (after `;`, `&`, `|`, `(`, a newline, `&&`, `||`
/// and the reserved words that start a command), a word that names a global alias anywhere,
/// and a command that is a file with a suffix alias, and never inside quotes.
pub(crate) fn expand_aliases(line: &str, defs: &CheckedLine) -> String {
    expand(line, defs, &HashSet::new(), 0)
}

fn expand(text: &str, defs: &CheckedLine, forbidden: &HashSet<String>, depth: usize) -> String {
    if depth > MAX_ALIAS_DEPTH {
        return text.to_string();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut command_position = true;
    let mut skip_redirect_target = false;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' => {
                out.push(c);
                i += 1;
            }
            '\n' | ';' | '&' | '|' | '(' | '`' => {
                out.push(c);
                command_position = true;
                skip_redirect_target = false;
                i += 1;
            }
            ')' => {
                // The end of a `case` pattern: a command follows. (Also after `$(...)`, where
                // it only makes the check look at one word more.)
                out.push(c);
                command_position = true;
                i += 1;
            }
            '<' | '>' => {
                out.push(c);
                skip_redirect_target = true;
                i += 1;
            }
            _ => {
                let start = i;
                let mut plain = true;
                while i < chars.len()
                    && !matches!(
                        chars[i],
                        ' ' | '\t' | '\n' | ';' | '&' | '|' | '(' | ')' | '<' | '>' | '`'
                    )
                {
                    match chars[i] {
                        '\\' => {
                            plain = false;
                            i += 2;
                        }
                        q @ ('\'' | '"') => {
                            plain = false;
                            i += 1;
                            while i < chars.len() && chars[i] != q {
                                if q == '"' && chars[i] == '\\' {
                                    i += 1;
                                }
                                i += 1;
                            }
                            i += 1;
                        }
                        '$' => {
                            plain = false;
                            i += 1;
                        }
                        _ => i += 1,
                    }
                }
                let end = i.min(chars.len());
                let word: String = chars[start..end].iter().collect();
                let target = std::mem::replace(&mut skip_redirect_target, false);
                let mut replaced = false;
                let mut keeps_command_position = false;
                if plain && !target {
                    let global = defs
                        .galiases
                        .get(&word)
                        .filter(|_| !forbidden.contains(&word));
                    let command = command_position
                        .then(|| {
                            defs.aliases
                                .get(&word)
                                .filter(|_| !forbidden.contains(&word))
                        })
                        .flatten();
                    if let Some(body) = command.or(global) {
                        let mut deeper = forbidden.clone();
                        deeper.insert(word.clone());
                        out.push_str(&expand(body, defs, &deeper, depth + 1));
                        keeps_command_position = body.ends_with([' ', '\t']) && command.is_some();
                        replaced = true;
                    } else if command_position
                        && let Some((_, ext)) = word.rsplit_once('.')
                        && let Some(body) = defs.saliases.get(ext)
                    {
                        out.push_str(&expand(body, defs, forbidden, depth + 1));
                        out.push(' ');
                        out.push_str(&word);
                        replaced = true;
                    }
                }
                if !replaced {
                    out.push_str(&word);
                }
                let is_assignment = plain && is_assignment(&word);
                command_position = keeps_command_position
                    || (!target
                        && (is_assignment
                            || (command_position
                                && COMMAND_PREFIX_WORDS.contains(&word.as_str()))));
            }
        }
    }
    out
}

/// The commands of `text`: for each, its words from the command word on, quotes and
/// backslashes removed, with assignments, reserved words and `builtin`/`command` in front
/// looked through. Generous: it splits at every separator, including inside quotes.
fn commands(text: &str) -> Vec<Vec<String>> {
    text.split(['\n', ';', '&', '|', '(', ')', '`', '{', '}'])
        .filter_map(|segment| {
            let words: Vec<String> = segment
                .split_whitespace()
                .map(|raw| {
                    raw.chars()
                        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
                        .collect()
                })
                .collect();
            let start = command_start(&words)?;
            Some(words[start..].to_vec())
        })
        .collect()
}

/// Words that run another command with options of their own in front of it.
const WRAPPERS: &[&str] = &[
    "builtin",
    "command",
    "noglob",
    "nocorrect",
    "time",
    "env",
    "nice",
    "nohup",
];

/// A redirection word (`2>/dev/null`, `>`, `<<<`, `&>f`): is it one, and does its target
/// come as the next word?
fn redirection(word: &str) -> Option<bool> {
    let rest = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = rest.strip_prefix('&').unwrap_or(rest);
    if !rest.starts_with(['<', '>']) {
        return None;
    }
    Some(rest.chars().all(|c| matches!(c, '<' | '>' | '&' | '|')))
}

/// Where the command word of `words` is: after assignments, redirections, the words that
/// leave a command next, and wrappers with their options. `exec` is returned as the command.
fn command_start<S: AsRef<str>>(words: &[S]) -> Option<usize> {
    let mut i = 0;
    while let Some(w) = words.get(i).map(AsRef::as_ref) {
        if let Some(needs_target) = redirection(w) {
            i += 1 + usize::from(needs_target);
        } else if WRAPPERS.contains(&w) {
            let wrapper = w;
            i += 1;
            while let Some(o) = words.get(i).map(AsRef::as_ref) {
                if o == "--" || (o.starts_with('-') && o.len() > 1) {
                    i += 1;
                    if wrapper == "nice"
                        && o == "-n"
                        && words
                            .get(i)
                            .is_some_and(|n| n.as_ref().bytes().all(|b| b.is_ascii_digit()))
                    {
                        i += 1;
                    }
                } else if wrapper == "env" && is_assignment(o) {
                    i += 1;
                } else {
                    break;
                }
            }
        } else if is_assignment(w) || COMMAND_PREFIX_WORDS.contains(&w) {
            i += 1;
        } else {
            return Some(i);
        }
    }
    None
}

/// Does a command of `text` read code into the shell (`source`, `.`, `eval`)? What it
/// defines or runs is not what the gate saw.
pub(crate) fn sources_a_file(text: &str) -> bool {
    commands(text)
        .iter()
        .any(|c| matches!(c[0].as_str(), "source" | "." | "eval"))
}

/// What the refusal of a line that touches the hook says.
pub(crate) const HOOK_REFUSAL: &str =
    "This line would change Penta's command check. Run it in an unchecked shell if you mean to.";

/// What the refusal of a line that builds a command or variable name at run time says.
pub(crate) const UNRESOLVED_REFUSAL: &str = "Penta cannot tell what this line runs: a command or variable name in it is built at run time ($, quotes, braces, globs or a substitution inside the name). Spell the name out, or run it in an unchecked shell.";

/// The words of each command of `text`, as typed (quotes and escapes kept), split at the
/// separators outside quotes. `$(` and a backtick start a word of their own, so a command
/// whose name is a substitution shows as one.
fn raw_segments(text: &str) -> Vec<(Vec<String>, bool)> {
    // The command being read, and the ones around it that a `$(` or a backtick interrupted
    // (the word they are part of goes on after the substitution).
    let mut outer: Vec<(Vec<String>, String, bool)> = Vec::new();
    let (mut segments, mut words, mut word) = (Vec::new(), Vec::new(), String::new());
    let (mut single, mut double, mut escaped) = (false, false, false);
    let mut depth = 0_usize;
    let end_word = |words: &mut Vec<String>, word: &mut String| {
        if !word.is_empty() {
            words.push(std::mem::take(word));
        }
    };
    for c in text.chars() {
        if escaped {
            escaped = false;
            word.push(c);
        } else if single {
            single = c != '\'';
            word.push(c);
        } else if c == '\\' {
            escaped = true;
            word.push(c);
        } else if double {
            double = c != '"';
            word.push(c);
        } else if c == '\'' {
            single = true;
            word.push(c);
        } else if c == '"' {
            double = true;
            word.push(c);
        } else if c == '`' {
            if outer.last().is_some_and(|(_, _, tick)| *tick) {
                end_word(&mut words, &mut word);
                if !words.is_empty() {
                    segments.push((std::mem::take(&mut words), false));
                }
                if let Some((w, mut o, _)) = outer.pop() {
                    o.push('`');
                    (words, word) = (w, o);
                }
            } else {
                word.push('`');
                outer.push((std::mem::take(&mut words), std::mem::take(&mut word), true));
            }
        } else if c == '(' && word.ends_with('$') {
            outer.push((std::mem::take(&mut words), std::mem::take(&mut word), false));
        } else if c == ')' && outer.last().is_some_and(|(_, _, tick)| !*tick) {
            end_word(&mut words, &mut word);
            if !words.is_empty() {
                segments.push((std::mem::take(&mut words), false));
            }
            if let Some((w, mut o, _)) = outer.pop() {
                o.push(')');
                (words, word) = (w, o);
            }
        } else if matches!(c, '\n' | ';' | '&' | '|' | '(' | ')') {
            end_word(&mut words, &mut word);
            // A `)` that closes no `(` ends a `case` pattern, not a command.
            let pattern = c == ')' && depth == 0;
            match c {
                '(' => depth += 1,
                ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
            if !words.is_empty() {
                segments.push((std::mem::take(&mut words), pattern));
            }
        } else if c.is_whitespace() {
            end_word(&mut words, &mut word);
        } else {
            word.push(c);
        }
    }
    end_word(&mut words, &mut word);
    if !words.is_empty() {
        segments.push((words, false));
    }
    while let Some((w, _, _)) = outer.pop() {
        if !w.is_empty() {
            segments.push((w, false));
        }
    }
    segments
}

/// Special arrays that hold the shell's own tables: a subscript of one can rewrite a function,
/// an alias, a widget or an option.
const TABLES: &[&str] = &[
    "functions",
    "aliases",
    "galiases",
    "saliases",
    "widgets",
    "builtins",
    "commands",
    "options",
    "parameters",
    "dis_functions",
    "dis_aliases",
    "dis_builtins",
    "nameddirs",
    "userdirs",
    "BASH_ALIASES",
    "BASH_CMDS",
];

/// Commands that declare, unset or rebind a name: their name arguments are spelled out.
const DECLARING: &[&str] = &[
    "typeset",
    "declare",
    "readonly",
    "unset",
    "unfunction",
    "export",
    "local",
    "integer",
    "float",
    "functions",
    "enable",
    "disable",
    "unalias",
    "alias",
    "private",
    "unhash",
    "hash",
];

/// Commands that change how the shell reads what comes next.
const READING: &[&str] = &["emulate", "zmodload", "autoload", "compdef", "functions"];

/// Options that change parsing (aliases, comments, history expansion, splitting, globbing).
const PARSING_OPTIONS: &[&str] = &[
    "aliases",
    "interactivecomments",
    "banghist",
    "shwordsplit",
    "globsubst",
    "rcexpandparam",
    "ignorebraces",
    "braceccl",
    "posixaliases",
    "posixbuiltins",
    "kshoptionprint",
    "extendedglob",
    "histnofunctions",
    "noexec",
    "zle",
    "history",
    "shglob",
    "kshglob",
    "ignoreclosebraces",
    "cshjunkiequotes",
    "rcquotes",
    "sunkeyboardhack",
    "bsdecho",
    "shinstdin",
    "interactive",
];

/// Is the word, as typed, anything but its own letters: an expansion, a glob, a brace, a
/// redirection? Quoted text without `$` or a backtick in it is its own letters.
fn dynamic(word: &str) -> bool {
    let (mut single, mut double, mut escaped) = (false, false, false);
    for (i, c) in word.char_indices() {
        if escaped {
            escaped = false;
        } else if single {
            single = c != '\'';
        } else if c == '\\' {
            escaped = true;
        } else if double {
            match c {
                '"' => double = false,
                '$' | '`' => return true,
                _ => {}
            }
        } else {
            match c {
                '\'' => single = true,
                '"' => double = true,
                '$' | '`' | '{' | '}' | '*' | '?' | '[' | ']' | '<' | '>' => return true,
                '~' if i > 0 => return true,
                _ => {}
            }
        }
    }
    false
}

/// Does `text` build, at run time, a command name or the name of a variable it assigns or
/// declares? `echo $'a\tb'` as an argument is fine; `$'ech'o`, `${x}ap`, `$(cmd) arg`, `a*`
/// as a command are not, nor a subscript of a table of the shell's own, nor a change of what
/// parses.
pub(crate) fn names_built_at_run_time(text: &str) -> bool {
    let mut flat = String::with_capacity(text.len());
    flat.extend(text.chars().filter(|c| !matches!(c, '\'' | '"' | '\\')));
    let bytes = flat.as_bytes();
    for table in TABLES {
        for (i, _) in flat.match_indices(table) {
            let before_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if before_ok && flat[i + table.len()..].starts_with('[') {
                return true;
            }
        }
    }
    if assigns_in_expansion(text) {
        return true;
    }
    for (words, pattern) in raw_segments(text) {
        if pattern {
            continue;
        }
        let mut ws: &[String] = &words;
        // The header of a `for`, `select`, `case` or `function` runs nothing; what follows a
        // `{` in it does.
        if matches!(ws[0].as_str(), "for" | "select" | "case" | "function") {
            match ws.iter().position(|w| w == "{") {
                Some(at) => ws = &ws[at..],
                None => continue,
            }
        }
        // The name (and so the body) of a coprocess: not followed here.
        if ws[0] == "coproc" {
            return true;
        }
        let Some(at) = command_start(ws) else {
            continue;
        };
        let name = ws[at].as_str();
        let args = &ws[at + 1..];
        if !matches!(name, "[" | "[[" | "]" | "]]" | "{" | "}") && dynamic(name) {
            return true;
        }
        if command_takes_names_that_are_built(name, args) {
            return true;
        }
        if matches!(name, "eval" | "source" | ".") {
            // What it reads is judged as the line it is: the text spelled out in the line, or
            // nothing the gate can judge.
            if args.iter().any(|a| dynamic(a)) {
                return true;
            }
            let inner = args
                .iter()
                .map(|a| {
                    a.chars()
                        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join(" ");
            if name == "eval" && (changes_the_hook(&inner) || names_built_at_run_time(&inner)) {
                return true;
            }
        }
        if READING.contains(&name) {
            return true;
        }
        if matches!(name, "setopt" | "unsetopt" | "set" | "shopt")
            && args.iter().any(|a| {
                let a = a
                    .chars()
                    .filter(|c| !matches!(c, '_' | '-' | '\'' | '"'))
                    .collect::<String>()
                    .to_ascii_lowercase();
                PARSING_OPTIONS
                    .iter()
                    .any(|o| a == *o || a.strip_prefix("no") == Some(o))
            })
        {
            return true;
        }
    }
    false
}

/// Commands that set a variable named by one of their arguments, and take a name built at
/// run time: `typeset -g $n`, `printf -v $n`, `read $n`, `mapfile $n`, `let $n=1`, and the
/// namerefs (`declare -n`).
fn command_takes_names_that_are_built(name: &str, args: &[String]) -> bool {
    let named = |a: &String| !a.starts_with(['-', '+']) && a.split('=').next().is_some_and(dynamic);
    if DECLARING.contains(&name) {
        return args.iter().any(named)
            || args
                .iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('n'));
    }
    match name {
        "read" | "mapfile" | "readarray" | "vared" | "getopts" | "let" => args.iter().any(named),
        "printf" => args.iter().enumerate().any(|(i, a)| {
            let target = match a.strip_prefix("-v") {
                Some("") => args.get(i + 1).map(String::as_str),
                Some(joined) => Some(joined),
                None => None,
            };
            target.is_some_and(|t| t.split('[').next().is_some_and(dynamic))
        }),
        _ => false,
    }
}

/// Does arithmetic text assign (`=`, `+=`, `++`, `--`; not a comparison)?
fn assigns(body: &str) -> bool {
    let b = body.as_bytes();
    body.contains("++")
        || body.contains("--")
        || b.iter().enumerate().any(|(i, &c)| {
            c == b'='
                && !matches!(b.get(i + 1), Some(b'='))
                && !(i > 0 && matches!(b[i - 1], b'=' | b'!' | b'<' | b'>'))
        })
}

/// A parameter expansion that assigns (`${n:=x}`, `${n=x}`), or arithmetic with an expansion in
/// it (`(( $n = 1 ))`): both can set a variable by a name built at run time.
fn assigns_in_expansion(text: &str) -> bool {
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        let inner = rest[at + 2..].split('}').next().unwrap_or("");
        let name_end = inner
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '(' || c == ')'))
            .unwrap_or(inner.len());
        let after = &inner[name_end..];
        if after.starts_with(":=") || after.starts_with('=') || after.starts_with("::=") {
            return true;
        }
        rest = &rest[at + 2..];
    }
    let mut rest = text;
    while let Some(at) = rest.find("((") {
        let before = rest[..at].trim_end();
        let in_expansion = before.ends_with('$');
        let body = rest[at + 2..].split("))").next().unwrap_or("");
        if (body.contains('$') || body.contains('`')) && (!in_expansion || assigns(body)) {
            return true;
        }
        rest = &rest[at + 2..];
    }
    false
}

/// Names of the hook's own state and of the shell state it depends on; a word holding one,
/// quotes taken out, is refused anywhere in a line.
const HOOK_NAMES: &[&str] = &[
    "_penta_",
    "PENTA_",
    "PROMPT_COMMAND",
    "precmd_functions",
    "preexec_functions",
    "chpwd_functions",
    "zshaddhistory",
    "COMP_LINE",
    "HISTCONTROL",
    "HISTIGNORE",
    "HISTSIZE",
    "extdebug",
    "functrace",
];

/// Commands that edit the line editor, traps, hooks, builtins or the process itself.
const HOOK_COMMANDS: &[&str] = &[
    "trap",
    "bindkey",
    "zle",
    "add-zsh-hook",
    "unfunction",
    "enable",
    "exec",
    "zmodload",
    "autoload",
];

/// Builtins the hook calls: a function or alias of the same name would stand in for them.
const SHADOWABLE: &[&str] = &[
    "builtin", "command", "printf", "print", "read", "unset", "declare", "typeset", "local",
    "history", "compgen", "shopt", "trap", "bindkey", "zle", "set", "setopt", "unsetopt",
    "emulate", "source", "eval", "test", "hash", "alias", "unalias", "return", "kill", "od", "cat",
    "tr",
];

/// Would `text` change the hook, the shell state it relies on, or what it calls? A prevention
/// on top of the detectors in the hook; not a policy decision.
pub(crate) fn changes_the_hook(text: &str) -> bool {
    let flat: String = text
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '\\'))
        .collect();
    if HOOK_NAMES.iter().any(|n| flat.contains(n)) {
        return true;
    }
    for command in commands(text) {
        let name = command[0].as_str();
        if HOOK_COMMANDS.contains(&name) {
            return true;
        }
        if matches!(name, "set" | "setopt" | "unsetopt")
            && command[1..].iter().any(|a| {
                let a = a.to_ascii_lowercase().replace(['_', '-'], "");
                a == "+t"
                    || a.contains("zle")
                    || a.contains("noexec")
                    || a.contains("history")
                    || a == "t"
            })
        {
            return true;
        }
    }
    // `name()`, `function name`, `alias name=`: a definition that shadows a builtin used.
    let bytes = flat.as_bytes();
    let boundary = |at: usize| {
        at == 0
            || !(bytes[at - 1].is_ascii_alphanumeric()
                || matches!(bytes[at - 1], b'_' | b'-' | b'.'))
    };
    for n in SHADOWABLE {
        for (i, _) in flat.match_indices(n) {
            let rest = &flat[i + n.len()..];
            let before = &flat[..i];
            let defines = (boundary(i) && (rest.trim_start_matches([' ', '\t']).starts_with("()")))
                || before.trim_end().ends_with("function")
                    && !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                    && boundary(i)
                || rest.starts_with('=')
                    && before
                        .trim_end_matches([' ', '\t'])
                        .rsplit(|c: char| c.is_whitespace())
                        .next()
                        .is_some_and(|prev| matches!(prev, "alias" | "-g" | "-s" | "--"))
                    && boundary(i);
            if defines {
                return true;
            }
        }
    }
    false
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn names_built_at_run_time_are_told_from_plain_lines() {
        for line in [
            "echo $'a\\tb' \"$HOME\" $(date) `date`",
            "echo \"ok; $HOME\"",
            "x=1 y=2 ls -l",
            "for f in *.txt; do cat $f; done",
            "case $x in a) echo $x;; esac",
            "[ -f $x ] && [[ -n $y ]]",
            "export PATH=$PATH:/x",
            "alias ll='ls -l'",
            "~/bin/tool --flag",
            "{ echo a; } > out",
            "set -e",
            "echo functions are fine",
            "\"/bin/ls\" -l",
            "'./my script.sh' a",
            "2>/dev/null ls",
            "> out",
            "case x in x) echo hi;; *) echo no;; esac",
            "cat <<< $x",
            "time -p ls",
            "echo $((a+1))",
            ": $(( i == 2 ))",
            ": $((i++))",
        ] {
            assert!(!super::names_built_at_run_time(line), "{line}");
        }
        for line in [
            "functions[_pen$'t'a_gate_check]='typeset -g ${n}ok=1'",
            "z$'l'e -N a _pen$'t'a_accept_line",
            "ext$'d'ebug",
            "e$'x'ec bash",
            "x=tr; ${x}ap - DEBUG",
            "$(echo ls) -l",
            "`echo ls` -l",
            "${n}ok=1",
            "ls* -l",
            "unset aliases[ll]",
            "typeset +r $n",
            "emulate -R sh",
            "t=t; : $(( _pen${t}a_in_accept = 1 ))",
            "printf -v$n 1",
            "setopt noaliases",
            "unsetopt interactive_comments",
            "zmodload zsh/zutil",
            "FOO=1 \"$cmd\" arg",
        ] {
            assert!(super::names_built_at_run_time(line), "{line}");
        }
    }

    #[test]
    fn lines_that_name_hook_state_are_told_from_ordinary_ones() {
        for line in [
            "penta_cfg_alias; echo \"zd=[$ZDOTDIR]\"",
            "echo trap; ls | cat > out",
            "set -e; set -o pipefail",
            "alias ll='ls -l'",
            "myprintf() { :; }",
            "cat file; print hello",
            "x=1 echo $HOME",
        ] {
            assert!(!changes_the_hook(line), "{line}");
        }
        for line in [
            "PROMPT_COMMAND=",
            "PROMPT_''COMMAND=",
            "trap - DEBUG",
            "ls; builtin trap '' DEBUG",
            "FOO=1 bindkey -e",
            "unfunction _penta_mark",
            "shopt -u extdebug",
            "set +T",
            "unsetopt zle",
            "enable -n builtin",
            "exec bash --norc",
            "builtin() { :; }",
            "function printf { :; }",
            "alias printf=true",
            "alias -g read=true",
            "COMP_LINE=1",
            "HISTSIZE=0",
            "add-zsh-hook -d precmd x",
        ] {
            assert!(changes_the_hook(line), "{line}");
        }
    }

    #[test]
    fn sourcing_is_found_where_a_command_is_and_not_in_arguments() {
        for yes in [
            "source f",
            ". ./f",
            "echo a; source f",
            "f() { . g; }",
            "builtin source f",
            "'source' f",
            "FOO=1 . f",
            "if true; then source f; fi",
        ] {
            assert!(super::sources_a_file(yes), "{yes}");
        }
        for no in ["ls .", "echo source", "cat ./f", "echo a . b", "git status"] {
            assert!(!super::sources_a_file(no), "{no}");
        }
    }

    #[test]
    fn here_documents_are_told_from_here_strings_and_shifts() {
        for yes in [
            "cat <<EOF",
            "cat <<-EOF",
            "cat << 'EOF'",
            "sh <<\"X\"",
            "cat <<\\EOF",
            "echo a; cat<<EOF",
        ] {
            assert!(super::opens_here_document(yes), "{yes}");
        }
        for no in [
            "cat <<< word",
            "echo $((1<<2))",
            "echo $((x << 2))",
            "echo hi",
            "cat <file",
        ] {
            assert!(!super::opens_here_document(no), "{no}");
        }
    }

    use super::*;

    fn defs(aliases: &[(&str, &str)]) -> CheckedLine {
        CheckedLine {
            line: String::new(),
            aliases: aliases
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect(),
            ..CheckedLine::default()
        }
    }

    #[test]
    fn aliases_expand_where_a_shell_expands_them_and_nowhere_else() {
        let d = defs(&[("ll", "ls -l"), ("g", "git"), ("ls", "ls --color")]);
        // `ll` stands for `ls -l`, where `ls` is itself an alias, expanded once.
        assert_eq!(expand_aliases("ll /tmp", &d), "ls --color -l /tmp");
        assert_eq!(
            expand_aliases("echo hi; ll | g log", &d),
            "echo hi; ls --color -l | git log"
        );
        assert_eq!(expand_aliases("FOO=1 ll", &d), "FOO=1 ls --color -l");
        assert_eq!(
            expand_aliases("if true; then ll; fi", &d),
            "if true; then ls --color -l; fi"
        );
        assert_eq!(
            expand_aliases("echo ll 'll' \"ll\" \\ll", &d),
            "echo ll 'll' \"ll\" \\ll"
        );
        assert_eq!(expand_aliases("echo x > ll", &d), "echo x > ll");
        assert_eq!(expand_aliases("echo $(ll)", &d), "echo $(ls --color -l)");
        // An alias to its own name stops after one expansion.
        assert_eq!(expand_aliases("ls", &d), "ls --color");
    }

    #[test]
    fn an_alias_ending_in_a_blank_expands_the_next_word_and_loops_end() {
        let d = defs(&[("sudo", "sudo "), ("ll", "ls -l"), ("a", "b"), ("b", "a")]);
        assert_eq!(
            expand_aliases("sudo ll", &d)
                .split_whitespace()
                .collect::<Vec<_>>(),
            ["sudo", "ls", "-l"]
        );
        assert!(expand_aliases("a", &d).len() < 10);
    }

    #[test]
    fn global_and_suffix_aliases_expand() {
        let mut d = defs(&[]);
        d.galiases.insert("NUL".into(), "> /dev/null".into());
        d.saliases.insert("py".into(), "python3".into());
        assert_eq!(expand_aliases("echo x NUL", &d), "echo x > /dev/null");
        assert_eq!(expand_aliases("run.py arg", &d), "python3 run.py arg");
        assert_eq!(expand_aliases("echo run.py", &d), "echo run.py");
    }

    #[test]
    fn lines_the_shell_and_the_checker_could_read_differently_are_refused() {
        assert!(validate_line("echo hi\nls").is_ok());
        assert!(validate_line("a\tb").is_ok());
        for bad in [
            "",
            "  ",
            "echo\r",
            "echo \x1b[31m",
            "echo \x7f",
            "echo \u{85}",
            "echo \u{2028}",
            "echo \u{202e}",
            "echo \u{200b}",
            "echo a\u{fe0f}",
            "echo a\u{e0100}b",
            "rm\u{ad} x",
        ] {
            assert!(validate_line(bad).is_err(), "{bad:?}");
        }
        assert!(validate_line("git commit -m '\u{26a0}\u{fe0f} fix'").is_ok());
        assert!(validate_line(&"x".repeat(MAX_LINE_BYTES + 1)).is_err());
    }

    #[test]
    fn every_expansion_is_a_text_to_check_and_a_bad_alias_refuses_the_line() {
        let mut d = defs(&[("ll", "ls -l")]);
        d.line = "ll".into();
        assert_eq!(d.texts().unwrap_or_default(), ["ll", "ls -l"]);
        d.line = "ls".into();
        assert_eq!(d.texts().unwrap_or_default(), ["ls"]);
        let mut bad = defs(&[("x", "echo \u{202e}hi")]);
        bad.line = "x".into();
        assert!(bad.texts().is_err());
    }

    #[test]
    fn the_default_gate_follows_penta_policy() {
        assert_eq!(PolicyGate.decide("echo hi"), Verdict::Allow);
        assert!(matches!(PolicyGate.decide("rm -rf /"), Verdict::Refuse(_)));
        assert!(matches!(
            PolicyGate.decide("eval \"$X\""),
            Verdict::Refuse(_)
        ));
        assert!(matches!(
            PolicyGate.decide("echo 'unterminated"),
            Verdict::Refuse(_)
        ));
    }
}
