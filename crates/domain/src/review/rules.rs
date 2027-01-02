//! The built-in rule catalogue, the pattern rules and the shared text helpers.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use super::{Engine, Level, ReviewFinding, RuleInfo, RuleKind};

/// Every built-in rule, as the Rules list shows it. Each says what it finds and what it cannot.
pub const RULES: &[RuleInfo] = &[
    RuleInfo {
        id: "penta.sql-injection",
        title: "SQL built from request data",
        cwe: "CWE-89",
        level: Level::Error,
        kind: RuleKind::Taint,
        languages: "JavaScript, TypeScript, Python",
        what: "Data from a request, the command line or the page address reaches the query text of query, execute or raw calls through assignment, concatenation, a template or a format.",
        limits: "One function at a time: a value passed to another function or returned from one is not followed. A query given as a plain string with the data passed separately is not reported. Any object with a query, execute or raw method counts as a database. Query builders are not modelled.",
    },
    RuleInfo {
        id: "penta.command-injection",
        title: "Command built from request data",
        cwe: "CWE-78",
        level: Level::Error,
        kind: RuleKind::Taint,
        languages: "JavaScript, TypeScript, Python",
        what: "Tainted data reaches child_process exec or execSync, os.system, os.popen, or a subprocess call run with shell=True.",
        limits: "One function at a time. A command given as a list (no shell) is not reported, though a tainted argument can still change what runs. spawn and execFile are not reported.",
    },
    RuleInfo {
        id: "penta.code-injection",
        title: "Code or template built from request data",
        cwe: "CWE-95",
        level: Level::Error,
        kind: RuleKind::Taint,
        languages: "JavaScript, TypeScript, Python",
        what: "Tainted data reaches eval, new Function, vm.run*, a string given to setTimeout, Python eval, exec or compile, or render_template_string.",
        limits: "One function at a time. A call made through an alias of eval (const e = eval) is not recognised.",
    },
    RuleInfo {
        id: "penta.xss",
        title: "Page markup built from request data",
        cwe: "CWE-79",
        level: Level::Warning,
        kind: RuleKind::Taint,
        languages: "JavaScript, TypeScript, Python",
        what: "Tainted data is assigned to innerHTML or outerHTML, written with document.write or insertAdjacentHTML, or wrapped by Markup, mark_safe or HttpResponse.",
        limits: "Framework escaping is not modelled: a template engine that escapes by default is not seen, and a value returned straight from a handler is not reported.",
    },
    RuleInfo {
        id: "penta.path-traversal",
        title: "File path built from request data",
        cwe: "CWE-22",
        level: Level::Warning,
        kind: RuleKind::Taint,
        languages: "JavaScript, TypeScript, Python",
        what: "Tainted data reaches the path of fs read, write and delete calls, sendFile, open, send_file, os.remove and shutil calls. basename and secure_filename clear the taint.",
        limits: "One function at a time. A check that rejects '..' before the call is not seen, so a guarded call is still reported. A prefix check on the resolved path is not modelled.",
    },
    RuleInfo {
        id: "penta.ssrf",
        title: "Request to an address built from request data",
        cwe: "CWE-918",
        level: Level::Warning,
        kind: RuleKind::Taint,
        languages: "JavaScript, TypeScript, Python",
        what: "Tainted data reaches the address of fetch, axios, http.get, got, requests, httpx or urlopen.",
        limits: "One function at a time. An address that starts with a fixed http(s)://host/ and only adds a path is not reported. An allow-list check before the call is not modelled.",
    },
    RuleInfo {
        id: "penta.unsafe-deserialization",
        title: "Data loaded into live objects",
        cwe: "CWE-502",
        level: Level::Error,
        kind: RuleKind::Taint,
        languages: "Python",
        what: "Tainted data reaches pickle.loads, pickle.load, marshal.loads or dill.loads; yaml.load or yaml.unsafe_load is reported whatever it reads unless a Safe loader is named.",
        limits: "One function at a time. JavaScript deserialisers are not covered.",
    },
    RuleInfo {
        id: "penta.hardcoded-secret",
        title: "Secret written in the source",
        cwe: "CWE-798",
        level: Level::Error,
        kind: RuleKind::Pattern,
        languages: "Every text file",
        what: "An AWS access key id, a private key block, or a password, secret, token or api key assigned a quoted value of eight or more characters.",
        limits: "Patterns only: a secret in a shape the patterns do not know is missed, and an obvious placeholder (changeme, example, your_key) is skipped by a word list that will miss some. Values are not checked against any service.",
    },
    RuleInfo {
        id: "penta.weak-crypto",
        title: "Broken hash or cipher",
        cwe: "CWE-327",
        level: Level::Warning,
        kind: RuleKind::Pattern,
        languages: "JavaScript, TypeScript, Python",
        what: "MD5 or SHA-1 hashing, DES, RC4 or ECB mode, createCipher.",
        limits: "Patterns only: the use is not examined, so an MD5 checksum that guards nothing is reported too. A call that passes usedforsecurity=False is skipped.",
    },
    RuleInfo {
        id: "penta.diff.removed-guard",
        title: "Caller check removed",
        cwe: "CWE-862",
        level: Level::Warning,
        kind: RuleKind::Diff,
        languages: "Any file in a git range",
        what: "A line the range removed names an authentication or permission check (isAuthenticated, login_required, authorize and similar) and no added line in the file names it again.",
        limits: "Word list only: a check renamed in the same change is read as removed unless the new name is on the list.",
    },
    RuleInfo {
        id: "penta.ci.untrusted-checkout",
        title: "CI runs a stranger's code with secrets",
        cwe: "CWE-829",
        level: Level::Error,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "A workflow started by pull_request_target, workflow_run or issue_comment fetches the code of a pull request, and a later step builds, installs or runs it, or starts an AI agent in it.",
        limits: "A commit passed on from an earlier step's output is not followed, and what a third-party action runs is not known. A label that has to be set first does not silence it: the code can change after the label.",
    },
    RuleInfo {
        id: "penta.ci.expression-injection",
        title: "Outsider's text written into a CI script",
        cwe: "CWE-94",
        level: Level::Error,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "${{ }} writes a title, body, comment, branch name or commit message into a run step or a github-script, directly or through env, or writes in what an AI agent answered.",
        limits: "Text passed on through step outputs, files or inputs is not followed. Values an outsider cannot choose freely (numbers, hashes) are not reported.",
    },
    RuleInfo {
        id: "penta.ci.env-injection",
        title: "Outsider's text sets CI variables",
        cwe: "CWE-74",
        level: Level::Error,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "A line writes a variable holding an outsider's text to GITHUB_ENV or GITHUB_PATH.",
        limits: "Only when both are on one line. A check of the value before it is written is not seen.",
    },
    RuleInfo {
        id: "penta.ci.untrusted-artifact",
        title: "CI trusts an artifact a stranger made",
        cwe: "CWE-829",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "A workflow started by workflow_run downloads an artifact of the other run, and a later step runs something or reads a file into the job's variables.",
        limits: "Whether the step touches the artifact's files is not known, and a check of their content is not seen.",
    },
    RuleInfo {
        id: "penta.ci.broad-permissions",
        title: "CI token can do more than it needs",
        cwe: "CWE-250",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "permissions: write-all, or no permissions named in a workflow anyone can start.",
        limits: "The repository's own default is not known here; if it is read-only, naming nothing is harmless. Whether each named permission is used is not checked.",
    },
    RuleInfo {
        id: "penta.ci.secrets-exposed",
        title: "CI hands over every secret",
        cwe: "CWE-522",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "toJSON(secrets), or secrets: inherit in a workflow anyone can start.",
        limits: "Secrets passed by name are not judged.",
    },
    RuleInfo {
        id: "penta.ci.spoofable-actor",
        title: "CI trusts whoever acted last",
        cwe: "CWE-290",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "github.actor is compared with a bot's name in a workflow anyone can start.",
        limits: "A second check beside it is not weighed.",
    },
    RuleInfo {
        id: "penta.ci.self-hosted-runner",
        title: "Strangers' jobs on your own machine",
        cwe: "CWE-284",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "A job with the self-hosted label starts from a pull request or another event a stranger can cause.",
        limits: "Whether the repository is public, or the machine is thrown away after each job, is not known. A runner named only by other labels is not seen.",
    },
    RuleInfo {
        id: "penta.ci.unpinned-action",
        title: "Third-party CI code that can change",
        cwe: "CWE-829",
        level: Level::Note,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "An action, reusable workflow or image named by a tag or branch, not by a commit hash or digest. Each is told once per file.",
        limits: "GitHub's own actions are not reported. Whether a pinned commit is a good one is not checked.",
    },
    RuleInfo {
        id: "penta.ci.agent-open-to-anyone",
        title: "Anyone can start the CI agent",
        cwe: "CWE-862",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "An AI agent starts on an event a stranger can cause with no check of who did, or a setting lets in people without write access, every bot or fork code.",
        limits: "Knows the common agents by action name or command. A check inside another action or a script file is not seen.",
    },
    RuleInfo {
        id: "penta.ci.agent-broad-tools",
        title: "CI agent may run any command",
        cwe: "CWE-250",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "An AI agent that reads what strangers write is allowed a whole shell, all of git or gh, or runs without asking.",
        limits: "What an allowed command can be made to do is not worked out, so a narrow list can still be unsafe.",
    },
    RuleInfo {
        id: "penta.ci.agent-untrusted-prompt",
        title: "Outsider's text in the CI agent's orders",
        cwe: "CWE-1427",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "A title, body, comment or branch name is written into an AI agent's prompt or arguments.",
        limits: "Text the agent fetches by itself is as untrusted and is not reported.",
    },
    RuleInfo {
        id: "penta.ci.agent-leaks-secrets",
        title: "CI agent's secrets can leak",
        cwe: "CWE-532",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "GitHub Actions",
        what: "The agent's full output goes to the log, or the commands it runs keep the step's secrets.",
        limits: "Only the switches of Claude Code are known.",
    },
    RuleInfo {
        id: "penta.agent.command-on-open",
        title: "Command that starts with the folder",
        cwe: "CWE-829",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "Agent and editor settings",
        what: "A hook, key helper or status line of a coding agent, or an editor task, runs a command for whoever opens the folder. Error when it downloads and runs code or reads keys, warning when it uses the network or fetches packages, note otherwise.",
        limits: "The script a command starts is not read. Settings in TOML or YAML are not covered.",
    },
    RuleInfo {
        id: "penta.agent.key-redirect",
        title: "Model key sent to another server",
        cwe: "CWE-522",
        level: Level::Error,
        kind: RuleKind::Config,
        languages: "Agent settings",
        what: "The folder's settings point the agent at a model address of their own, which gets the key and everything the agent reads.",
        limits: "A gateway your team runs looks the same; dismiss it if the address is yours.",
    },
    RuleInfo {
        id: "penta.agent.runs-without-asking",
        title: "Agent runs without asking",
        cwe: "CWE-250",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "Agent and editor settings",
        what: "The folder's settings let an agent run any command, use every tool or start every server without asking.",
        limits: "Only the widest grants are reported, not a narrow one that can be abused.",
    },
    RuleInfo {
        id: "penta.agent.mcp-server",
        title: "Unsafe tool server",
        cwe: "CWE-829",
        level: Level::Warning,
        kind: RuleKind::Config,
        languages: "MCP settings",
        what: "An MCP server fetched by a name whose content can change, started through a shell, or reached over plain HTTP.",
        limits: "What the server does is not checked.",
    },
    RuleInfo {
        id: "penta.agent.hidden-instruction",
        title: "Hidden orders for an agent",
        cwe: "CWE-1427",
        level: Level::Error,
        kind: RuleKind::Config,
        languages: "CLAUDE.md, AGENTS.md, rules, skills",
        what: "A file agents take orders from holds text a person does not see (invisible characters, orders in an HTML comment) or phrases that turn an agent against its user.",
        limits: "Known tricks only: a plainly worded harmful order is not recognised.",
    },
];

/// Where a finding is: lines and columns from 1, a column counting characters.
#[derive(Clone, Copy)]
pub(super) struct Span {
    pub line: usize,
    col: usize,
    end_line: usize,
    end_col: usize,
}

impl Span {
    /// `width` characters of one line.
    pub(super) fn on_line(line: usize, col: usize, width: usize) -> Self {
        Self {
            line,
            col,
            end_line: line,
            end_col: col + width,
        }
    }
}

/// A finding of a rule in [`RULES`], without its fingerprint; `None` for a rule not there.
pub(super) fn builtin(rule: &str, file: &str, at: Span, message: String) -> Option<ReviewFinding> {
    let info = super::rule_info(rule)?;
    Some(ReviewFinding {
        fingerprint: String::new(),
        rule_id: rule.to_string(),
        level: info.level,
        cwe: Some(info.cwe.to_string()),
        message,
        file: file.to_string(),
        line: to_u32(at.line),
        col: to_u32(at.col),
        end_line: to_u32(at.end_line),
        end_col: to_u32(at.end_col),
        trace: Vec::new(),
        engine: Engine::Builtin,
        tool: String::new(),
        in_diff: false,
        partial_fingerprints: BTreeMap::new(),
        suppression: None,
        group: None,
    })
}

static URL_PASSWORD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"://[^/\s@"']+@"#).ok());
static USER_FLAG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"((?:^|\s)(?:-[a-zA-Z]*u|--user|--proxy-user)(?:\s+|=)?["']?[^\s"':]*:)[^\s"']+"#)
        .ok()
});
static SECRET_FLAG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"(?i)((?:^|\s)--(?:password|passwd|pass|token|secret|api-?key)(?:\s+|=)|"#,
        r#"\bmysql(?:dump|admin)?\s(?:[^|;&]*\s)?-p)["']?[^\s"']+"#,
    ))
    .ok()
});

/// What a finding quotes of a line, in at most `most` characters. A password in a URL or
/// after a flag for one is left out, and a cut is made between words: half a key is not recognised as one.
pub(super) fn quoted(text: &str, most: usize) -> String {
    let mut text = text.trim().to_string();
    for (pattern, with) in [
        (&URL_PASSWORD, "://***@"),
        (&USER_FLAG, "${1}***"),
        (&SECRET_FLAG, "${1}***"),
    ] {
        if let Some(re) = pattern.as_ref() {
            text = re.replace_all(&text, with).into_owned();
        }
    }
    if let Some((end, _)) = text.char_indices().nth(most) {
        let end = text[..end].rfind(char::is_whitespace).unwrap_or(0);
        text.truncate(end);
        text.push('…');
    }
    text
}

/// Where a line and column are, for a text kept as one string.
pub(super) struct LineIndex<'a> {
    text: &'a str,
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        let mut starts = vec![0];
        starts.extend(text.match_indices('\n').map(|(i, _)| i + 1));
        Self { text, starts }
    }

    /// The 1-based line and character column of a byte offset.
    pub(super) fn pos(&self, byte: usize) -> (u32, u32) {
        let byte = byte.min(self.text.len());
        let line = self.starts.partition_point(|&s| s <= byte) - 1;
        let start = self.starts[line];
        let col = self
            .text
            .get(start..byte)
            .map_or(byte - start, |s| s.chars().count());
        (to_u32(line + 1), to_u32(col + 1))
    }
}

fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    CLike,
    Hash,
    Other,
}

fn family_of(path: &str) -> Family {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "java" | "c" | "cc" | "cpp" | "h" | "go"
        | "rs" | "cs" | "php" | "kt" | "swift" => Family::CLike,
        "py" | "rb" | "sh" | "yml" | "yaml" | "toml" => Family::Hash,
        _ => Family::Other,
    }
}

/// The text with every comment blanked to spaces (line ends kept), so offsets stay the same.
/// Strings are left alone and respected: `//` inside one is not a comment.
pub(super) fn blank_comments(path: &str, text: &str) -> String {
    let family = family_of(path);
    if family == Family::Other {
        return text.to_string();
    }
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let blank = |out: &mut [u8], from: usize, to: usize| {
        for byte in &mut out[from..to] {
            if *byte != b'\n' && *byte != b'\r' {
                *byte = b' ';
            }
        }
    };
    while i < b.len() {
        let c = b[i];
        if let Some(q) = quote {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == q || (c == b'\n' && q != b'`') {
                quote = None;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' | b'\'' | b'`' if family == Family::CLike || c != b'`' => {
                quote = Some(c);
                i += 1;
            }
            b'/' if family == Family::CLike && b.get(i + 1) == Some(&b'/') => {
                let end = b[i..]
                    .iter()
                    .position(|&x| x == b'\n')
                    .map_or(b.len(), |p| i + p);
                blank(&mut out, i, end);
                i = end;
            }
            b'/' if family == Family::CLike && b.get(i + 1) == Some(&b'*') => {
                let end = text[i + 2..].find("*/").map_or(b.len(), |p| i + 2 + p + 2);
                blank(&mut out, i, end);
                i = end;
            }
            b'#' if family == Family::Hash => {
                let end = b[i..]
                    .iter()
                    .position(|&x| x == b'\n')
                    .map_or(b.len(), |p| i + p);
                blank(&mut out, i, end);
                i = end;
            }
            _ => i += 1,
        }
    }
    // Blanking whole multi-byte characters keeps the text valid; a cut one cannot happen
    // because a comment ends at an ASCII byte or the end.
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Languages {
    All,
    Code,
}

struct PatternRule {
    rule: &'static str,
    regex: Regex,
    languages: Languages,
    /// Search the raw text instead of the text with comments blanked.
    raw: bool,
    message: &'static str,
    /// A match this says is not a finding: the match text and the capture group 2 if any.
    skip: fn(&str, &str) -> bool,
}

fn never(_: &str, _: &str) -> bool {
    false
}

pub(super) fn placeholder(_: &str, value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    const WORDS: [&str; 17] = [
        "changeme",
        "change_me",
        "example",
        "your_",
        "your-",
        "yourkey",
        "xxxx",
        "placeholder",
        "dummy",
        "sample",
        "<",
        "${",
        "{{",
        "process.env",
        "os.environ",
        "password123",
        "********",
    ];
    if WORDS.iter().any(|w| v.contains(w)) {
        return true;
    }
    // Four or fewer distinct characters read as filler (aaaaaaaa, 12121212).
    let mut distinct: Vec<char> = v.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    distinct.len() <= 4
}

fn keeps_usedforsecurity(matched: &str, _: &str) -> bool {
    matched.contains("usedforsecurity")
}

/// A pattern rule as written in the table: id, regex, languages, whether it is a secret rule,
/// its message, and its extra test.
type PatternRow = (
    &'static str,
    &'static str,
    Languages,
    bool,
    &'static str,
    fn(&str, &str) -> bool,
);

static PATTERNS: LazyLock<Vec<PatternRule>> = LazyLock::new(|| {
    let table: [PatternRow; 7] = [
        (
            "penta.hardcoded-secret",
            r"\bAKIA[0-9A-Z]{16}\b",
            Languages::All,
            true,
            "An AWS access key id is written in the source.",
            never,
        ),
        (
            "penta.hardcoded-secret",
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----",
            Languages::All,
            true,
            "A private key is written in the source.",
            never,
        ),
        (
            "penta.hardcoded-secret",
            r#"(?i)\b([a-z0-9_.-]*(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)[a-z0-9_.-]*)["']?\s*[:=]\s*["']([^"'\s]{8,})["']"#,
            Languages::All,
            true,
            "A credential is assigned a fixed value in the source.",
            placeholder,
        ),
        (
            "penta.weak-crypto",
            r#"createHash\(\s*["'](?:md5|sha1|md4)["']\s*\)"#,
            Languages::Code,
            false,
            "MD5 and SHA-1 are broken for anything that must resist forgery or collisions.",
            never,
        ),
        (
            "penta.weak-crypto",
            r#"\bhashlib\.(?:md5|sha1)\([^)\n]*\)|\bhashlib\.new\(\s*["'](?:md5|sha1)["'][^)\n]*\)"#,
            Languages::Code,
            false,
            "MD5 and SHA-1 are broken for anything that must resist forgery or collisions.",
            keeps_usedforsecurity,
        ),
        (
            "penta.weak-crypto",
            r"\bcreateCipher\(|\bcreateDecipher\(",
            Languages::Code,
            false,
            "createCipher derives its key with one MD5 round and no salt; use createCipheriv.",
            never,
        ),
        (
            "penta.weak-crypto",
            r#"createCipheriv\(\s*["'](?:des|des-ede|des-ede3|rc4|bf|[a-z0-9-]*-ecb)[a-z0-9-]*["']|\b(?:DES|ARC4|ARC2|Blowfish)\.new\(|\bMODE_ECB\b"#,
            Languages::Code,
            false,
            "This cipher or mode is broken or leaks patterns in the data.",
            never,
        ),
    ];
    table
        .into_iter()
        .filter_map(|(rule, pattern, languages, raw, message, skip)| {
            Some(PatternRule {
                rule,
                regex: Regex::new(pattern).ok()?,
                languages,
                raw,
                message,
                skip,
            })
        })
        .collect()
});

fn is_code(path: &str) -> bool {
    let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "py"
    )
}

/// The pattern rules' findings on one file. Fingerprints are set by the caller.
pub(super) fn scan_patterns(file: &str, text: &str) -> Vec<ReviewFinding> {
    let code = is_code(file);
    let blanked = blank_comments(file, text);
    let index = LineIndex::new(text);
    let mut out = Vec::new();
    for rule in PATTERNS.iter() {
        if rule.languages == Languages::Code && !code {
            continue;
        }
        let hay = if rule.raw { text } else { blanked.as_str() };
        for caps in rule.regex.captures_iter(hay) {
            let Some(whole) = caps.get(0) else { continue };
            let value = caps.get(2).map_or("", |m| m.as_str());
            if (rule.skip)(whole.as_str(), value) {
                continue;
            }
            let (line, col) = index.pos(whole.start());
            let (end_line, end_col) = index.pos(whole.end());
            let at = Span {
                line: line as usize,
                col: col as usize,
                end_line: end_line as usize,
                end_col: end_col as usize,
            };
            out.extend(builtin(rule.rule, file, at, rule.message.to_string()));
        }
    }
    out
}
