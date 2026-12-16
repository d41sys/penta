//! A small lexer that colours the file viewer: comments, strings, numbers and keywords for the
//! languages the engine reads and the common neighbours. It never fails: text it does not
//! know is drawn plain. Each line comes out as runs of `(text, Syntax)`.

use crate::theme::Syntax;

/// One coloured piece of a line.
pub(super) type Run = (String, Syntax);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    /// `//` and `/* */` comments, `'` `"` and backtick strings.
    CLike,
    /// `#` comments, triple-quoted strings.
    Python,
    /// `#` comments only (shell, YAML, TOML, Ruby).
    Hash,
    Plain,
}

fn family(path: &str) -> Family {
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|n| n.rsplit_once('.'))
        .map_or("", |(_, e)| e);
    match ext.to_ascii_lowercase().as_str() {
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" | "rs" | "go" | "java"
        | "kt" | "c" | "h" | "cc" | "cpp" | "hpp" | "cs" | "swift" | "php" | "scala" => {
            Family::CLike
        }
        "py" | "pyi" => Family::Python,
        "sh" | "bash" | "zsh" | "yml" | "yaml" | "toml" | "rb" | "pl" | "ini" | "cfg" => {
            Family::Hash
        }
        _ => Family::Plain,
    }
}

const C_KEYWORDS: &[&str] = &[
    "function",
    "const",
    "let",
    "var",
    "return",
    "if",
    "else",
    "for",
    "while",
    "do",
    "switch",
    "case",
    "break",
    "continue",
    "new",
    "class",
    "extends",
    "import",
    "export",
    "from",
    "default",
    "async",
    "await",
    "try",
    "catch",
    "finally",
    "throw",
    "typeof",
    "instanceof",
    "in",
    "of",
    "null",
    "undefined",
    "true",
    "false",
    "this",
    "interface",
    "type",
    "enum",
    "fn",
    "pub",
    "use",
    "mod",
    "struct",
    "impl",
    "match",
    "mut",
    "static",
    "void",
    "int",
    "string",
    "public",
    "private",
    "protected",
    "package",
    "func",
    "go",
    "defer",
    "self",
    "super",
];

const PY_KEYWORDS: &[&str] = &[
    "def", "class", "return", "if", "elif", "else", "for", "while", "in", "not", "and", "or", "is",
    "import", "from", "as", "with", "try", "except", "finally", "raise", "pass", "break",
    "continue", "lambda", "yield", "global", "nonlocal", "None", "True", "False", "async", "await",
    "del", "assert", "self",
];

/// The longest line the lexer colours; the rest of a longer line is drawn plain.
const MAX_LEX_LINE: usize = 4000;

/// `text` as coloured runs, one `Vec<Run>` per line (split on `\n`).
pub(super) fn highlight(path: &str, text: &str) -> Vec<Vec<Run>> {
    let fam = family(path);
    let mut lines: Vec<Vec<Run>> = Vec::new();
    let mut cur: Vec<Run> = Vec::new();
    let emit = |lines: &mut Vec<Vec<Run>>, cur: &mut Vec<Run>, piece: &str, kind: Syntax| {
        // A piece may span lines: cut it at each newline.
        let mut first = true;
        for part in piece.split('\n') {
            if !first {
                lines.push(std::mem::take(cur));
            }
            first = false;
            if !part.is_empty() {
                match cur.last_mut() {
                    Some((s, k)) if *k == kind => s.push_str(part),
                    _ => cur.push((part.to_string(), kind)),
                }
            }
        }
    };
    if fam == Family::Plain {
        for l in text.split('\n') {
            lines.push(if l.is_empty() {
                Vec::new()
            } else {
                vec![(l.to_string(), Syntax::Val)]
            });
        }
        return lines;
    }
    let keywords: &[&str] = if fam == Family::Python {
        PY_KEYWORDS
    } else {
        C_KEYWORDS
    };
    let b = text.as_bytes();
    let mut i = 0;
    let mut line_start = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            emit(&mut lines, &mut cur, "\n", Syntax::Val);
            i += 1;
            line_start = i;
            continue;
        }
        // Past the lexing limit on this line: plain to its end.
        if i - line_start > MAX_LEX_LINE {
            let end = text[i..].find('\n').map_or(b.len(), |n| i + n);
            emit(&mut lines, &mut cur, &text[i..end], Syntax::Val);
            i = end;
            continue;
        }
        let rest = &text[i..];
        // Comments.
        let comment_end = match fam {
            Family::CLike if rest.starts_with("//") => {
                Some(rest.find('\n').map_or(b.len(), |n| i + n))
            }
            Family::CLike if rest.starts_with("/*") => {
                Some(rest[2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2))
            }
            Family::Python | Family::Hash if c == b'#' => {
                Some(rest.find('\n').map_or(b.len(), |n| i + n))
            }
            _ => None,
        };
        if let Some(end) = comment_end {
            emit(&mut lines, &mut cur, &text[i..end], Syntax::Comment);
            i = end;
            continue;
        }
        // Strings.
        if c == b'"' || c == b'\'' || (c == b'`' && fam == Family::CLike) {
            let triple =
                fam == Family::Python && (rest.starts_with("\"\"\"") || rest.starts_with("'''"));
            let end = if triple {
                let q = &rest[..3];
                rest[3..].find(q).map_or(b.len(), |n| i + 3 + n + 3)
            } else {
                string_end(b, i, c, c == b'`')
            };
            emit(&mut lines, &mut cur, &text[i..end], Syntax::Str);
            i = end;
            continue;
        }
        if c.is_ascii_digit() {
            let mut end = i;
            while end < b.len()
                && (b[end].is_ascii_alphanumeric() || b[end] == b'.' || b[end] == b'_')
            {
                end += 1;
            }
            emit(&mut lines, &mut cur, &text[i..end], Syntax::Num);
            i = end;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let mut end = i;
            while end < b.len()
                && (b[end].is_ascii_alphanumeric() || b[end] == b'_' || b[end] == b'$')
            {
                end += 1;
            }
            let word = &text[i..end];
            let kind = if keywords.contains(&word) {
                Syntax::Kw
            } else {
                Syntax::Val
            };
            emit(&mut lines, &mut cur, word, kind);
            i = end;
            continue;
        }
        // Anything else (a punctuation byte, or the first byte of a multi-byte char) up to the
        // next ASCII byte the lexer would stop at.
        let mut end = i + 1;
        while end < b.len() && !b[end].is_ascii() {
            end += 1;
        }
        let kind = if c.is_ascii_punctuation() {
            Syntax::Punct
        } else {
            Syntax::Val
        };
        emit(&mut lines, &mut cur, &text[i..end], kind);
        i = end;
    }
    lines.push(cur);
    lines
}

/// The index after the string that starts at `from` with the quote `q`; a plain string ends at
/// its line's end when unterminated, a template (backtick) string may run on.
fn string_end(b: &[u8], from: usize, q: u8, multiline: bool) -> usize {
    let mut i = from + 1;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            c if c == q => return i + 1,
            b'\n' if !multiline => return i,
            _ => i += 1,
        }
    }
    b.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(lines: &[Vec<Run>]) -> String {
        lines
            .iter()
            .map(|l| l.iter().map(|(s, _)| s.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn highlighting_keeps_every_byte_and_line() {
        let src = "const a = `x\ny`; // c\n/* a\nb */ let é = 'q\\'';\n";
        let lines = highlight("a.js", src);
        assert_eq!(flat(&lines), src);
        assert_eq!(lines.len(), src.split('\n').count());
        let py = "x = '''a\nb''' # c\ndef f(): return 1\n";
        assert_eq!(flat(&highlight("a.py", py)), py);
        assert_eq!(flat(&highlight("notes.txt", py)), py);
    }

    #[test]
    fn a_comment_and_a_string_get_their_own_colour() {
        let lines = highlight("a.js", "let s = \"hi\"; // note");
        let kinds: Vec<Syntax> = lines[0].iter().map(|(_, k)| *k).collect();
        assert!(kinds.contains(&Syntax::Kw));
        assert!(kinds.contains(&Syntax::Str));
        assert_eq!(
            lines[0].last().map(|(s, k)| (s.as_str(), *k)),
            Some(("// note", Syntax::Comment))
        );
    }

    #[test]
    fn a_very_long_line_is_drawn_plain_past_the_limit() {
        let long = format!("x = \"{}\"", "a".repeat(MAX_LEX_LINE * 2));
        let src = format!("{long}\nok = 1");
        let lines = highlight("a.py", &src);
        assert_eq!(flat(&lines), src);
    }
}
