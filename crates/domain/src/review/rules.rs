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
];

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

fn placeholder(_: &str, value: &str) -> bool {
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
            let Some(info) = super::rule_info(rule.rule) else {
                continue;
            };
            out.push(ReviewFinding {
                fingerprint: String::new(),
                rule_id: rule.rule.to_string(),
                level: info.level,
                cwe: Some(info.cwe.to_string()),
                message: rule.message.to_string(),
                file: file.to_string(),
                line,
                col,
                end_line,
                end_col,
                trace: Vec::new(),
                engine: Engine::Builtin,
                tool: String::new(),
                in_diff: false,
                partial_fingerprints: BTreeMap::new(),
                suppression: None,
                group: None,
            });
        }
    }
    out
}
