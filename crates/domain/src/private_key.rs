//! Taking private keys out of text that leaves the workspace.

use std::sync::LazyLock;

use regex::Regex;

/// The longest text after a private key's header that is searched for the key.
const MAX_KEY_BYTES: usize = 64 * 1024;

const TAG: &str = "[REDACTED:SEC-PRIVATE-KEY]";

/// What stands between two lines of a key: line breaks (written out or as `\n`), indents, and
/// the marks of quotes, comments, diffs and line numbers.
const BREAK: &str = r"(?:[\s>#*/+-]|\\+[nrt]|[0-9]+[|:])*";

/// [`BREAK`], for lines that are string literals of their own.
const LITERAL_BREAK: &str = r#"(?:[\s>#*/+\-"',.\\]|\\+[nrt]|[0-9]+[|:])*"#;

/// The header lines of legacy PEM and PGP blocks.
const ATTRIBUTE: &str = r#"(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID): (?:"[^\r\n\\"]*")?[^\r\n\\"]*"#;

struct Patterns {
    header: Regex,
    footer: Regex,
    /// A run of key data.
    data: Regex,
    /// A line of a key among other text, after the escape it may start with.
    line: Regex,
    /// The short last line of a key: the one above the footer's.
    last_line: Regex,
    /// From the header to the end of what reads as a key, for one that was cut off.
    cut_off: Regex,
}

static PATTERNS: LazyLock<Option<Patterns>> = LazyLock::new(|| {
    let build = |pattern: &str| Regex::new(pattern).ok();
    Some(Patterns {
        header: build(r"-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----")?,
        footer: build(r"-----END (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----")?,
        data: build(r"(?:[A-Za-z0-9+/=_-]|\\/){16,}")?,
        line: build(r"(?<escape>\\+(?:[nrt]|u[0-9A-Fa-f]{4}))?(?:[A-Za-z0-9+/=]|\\/){40,}")?,
        last_line: build(
            r#"(?<escape>\\+(?:[nrt]|u[0-9A-Fa-f]{4}))?[A-Za-z0-9+/=]{1,39}(?<after>["'},;+\\ ]*(?:\\[nr]|\r?\n)[^\r\n\\]{0,200})$"#,
        )?,
        // A quote ends a JSON value too: only a full line of key data is followed past one.
        cut_off: build(&format!(
            r"^(?:{BREAK}(?:{ATTRIBUTE}|(?:[A-Za-z0-9+/=]|\\/){{16,}})|{LITERAL_BREAK}(?:[A-Za-z0-9+/=]|\\/){{40,}}|{LITERAL_BREAK}[A-Za-z0-9+/]{{1,15}}={{1,2}})+"
        ))?,
    })
});

/// Whether `span`, between a header and a footer, is to go whole: at least half of it is key
/// data, and it does not cross from one JSON field to another.
fn is_key(span: &str, data: &Regex) -> bool {
    let of_key: usize = data.find_iter(span).map(|m| m.len()).sum();
    let all = span.bytes().filter(|b| !b.is_ascii_whitespace()).count();
    of_key > 0 && of_key * 2 >= all && !["\":", "\"}", "\"]"].iter().any(|end| span.contains(end))
}

/// `text` with every PEM or PGP private key replaced by a tag, and how many there were. Where
/// other text outweighs the key between a header and a footer, only the lines of the key go.
#[must_use]
pub fn redact_private_keys(text: &str) -> (String, usize) {
    let Some(patterns) = &*PATTERNS else {
        return (text.to_string(), 0);
    };
    let mut out = String::with_capacity(text.len());
    let (mut kept, mut count) = (0, 0);
    let mut headers = patterns.header.find_iter(text).peekable();
    while let Some(found) = headers.next() {
        // Up to the next header, so each byte is looked at once.
        let next = headers.peek().map_or(text.len(), regex::Match::start);
        let end = text.floor_char_boundary(next.min(found.end() + MAX_KEY_BYTES));
        let rest = &text[found.end()..end];
        out.push_str(&text[kept..found.start()]);
        out.push_str(TAG);
        kept = found.end();
        count += 1;
        if let Some(footer) = patterns.footer.find(rest) {
            let span = &rest[..footer.start()];
            if is_key(span, &patterns.data) {
                kept += footer.end();
            } else {
                let tagged = format!("${{escape}}{TAG}");
                let lines = patterns.line.replace_all(span, &tagged);
                if patterns.line.is_match(span) {
                    let tagged = format!("{tagged}${{after}}");
                    out.push_str(&patterns.last_line.replace(&lines, tagged));
                } else {
                    out.push_str(span);
                }
                kept += span.len();
            }
        } else if let Some(key) = patterns.cut_off.find(rest) {
            kept += key.end();
        }
    }
    out.push_str(&text[kept..]);
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "MIICXQIBAAKBgQDiFot1RJKh5WJhYRXluItWI2CT8uZ4gbrHABWINhoOVkmCRet";

    fn redacted(text: &str) -> String {
        redact_private_keys(text).0
    }

    #[test]
    fn a_private_key_leaves_with_its_header() {
        for (label, sep) in [
            ("RSA PRIVATE KEY", "\n"),
            ("PRIVATE KEY", "\r\n"),
            ("ENCRYPTED PRIVATE KEY", "\n"),
            ("OPENSSH PRIVATE KEY", "\n12| "),
            ("PRIVATE KEY", "\n# "),
            ("PRIVATE KEY", "\nkey.pem:7:"),
            ("PRIVATE KEY", "\\n"),
            ("EC PRIVATE KEY", "\\n\" +\n  \""),
            ("PGP PRIVATE KEY BLOCK", "\n"),
            ("PRIVATE KEY", "' >> f\necho '"),
            ("PRIVATE KEY", "<br>"),
        ] {
            let body = format!("{sep}{KEY}{sep}{KEY}{sep}AB12=={sep}");
            let text =
                |end: &str| format!("before -----BEGIN {label}-----{body}{end}, \"after\": 1");
            let out = redacted(&text(&format!("-----END {label}-----")));
            assert!(!out.contains("MIICX") && !out.contains("AB12"), "{out}");
            assert!(out.starts_with(&format!("before {TAG}")), "{out}");
            assert!(out.ends_with("\"after\": 1"), "{out}");
            assert_eq!(redacted(&out), out);
            if !["pem", "echo", "<br>"].iter().any(|s| sep.contains(s)) {
                let out = redacted(&text(""));
                assert!(!out.contains("MIICX"), "{out}");
                assert!(out.ends_with("\"after\": 1"), "{out}");
            }
        }
        let legacy = format!(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,A1B2\n\n{KEY}\n{KEY}\n"
        );
        assert_eq!(redacted(&legacy), format!("{TAG}\n"));
        let gnupg = format!(
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v1.4.11 (GNU/Linux)\n\n{KEY}\n{KEY}\nWv3Jk8sLq2Nf6Tb9Xc1Hy5Gd7Rm\n=njUN\n"
        );
        assert!(!redacted(&gnupg).contains("Wv3J"), "{}", redacted(&gnupg));
        let ended = format!("{gnupg}-----END PGP PRIVATE KEY BLOCK-----");
        assert_eq!(redacted(&ended), TAG);
        let quoted = gnupg.replace("Version: GnuPG", "Comment: \"my key\"\nVersion: GnuPG");
        assert!(!redacted(&quoted).contains("Wv3J"));
        for prefix in [
            "{\"line\":\"",
            "2026-12-22T10:00:00.123456Z INFO [worker-7] (main.rs:120) app::handler::upload: ",
        ] {
            let end = if prefix.starts_with('{') { "\"}" } else { "" };
            let log = [
                "-----BEGIN PRIVATE KEY-----",
                KEY,
                KEY,
                "Wv3Jk8sLq2Nf6Tb9",
                "-----END PRIVATE KEY-----",
            ]
            .map(|line| format!("{prefix}{line}{end}\n"))
            .concat();
            let out = redacted(&log);
            assert!(!out.contains("MIICX") && !out.contains("Wv3J"), "{out}");
            assert_eq!(out.lines().count(), 5, "{out}");
        }
        let long = format!(
            "-----BEGIN PRIVATE KEY-----\n{}-----END PRIVATE KEY-----",
            format!("{KEY}\n").repeat(400)
        );
        assert_eq!(redacted(&long), TAG);
    }

    #[test]
    fn text_that_is_not_a_key_stays() {
        assert_eq!(
            redacted("A file with -----BEGIN PRIVATE KEY----- in it is a key."),
            format!("A file with {TAG} in it is a key.")
        );
        let certificate = "-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----";
        assert_eq!(redacted(certificate), certificate);
        // Code between two such strings is still there for whoever reviews it.
        let code = redacted(
            "if s.starts_with(\"-----BEGIN PRIVATE KEY-----\") { evil(); }\nif s.ends_with(\"-----END PRIVATE KEY-----\") { ok(); }",
        );
        assert!(code.contains("evil();") && code.contains("ok();"), "{code}");
    }

    #[test]
    fn a_report_stays_valid_json() -> Result<(), serde_json::Error> {
        for json in [
            format!(
                r#"{{"k":"-----BEGIN PRIVATE KEY-----\n{KEY}","descriptionOfTheService":"x"}}"#
            ),
            r#"{"a":{"m":"has -----BEGIN PRIVATE KEY-----"},"b":{"m":"two"},"c":"-----END PRIVATE KEY-----"}"#
                .to_string(),
            format!(
                r#"{{"a":"-----BEGIN PRIVATE KEY----- (what stands here is no key at all, but one line of it is, and so the rest of this text has to stay as it was)\n{KEY}\n-----END PRIVATE KEY-----"}}"#
            ),
            format!(
                r#"{{"a":[{{"b":"-----BEGIN PRIVATE KEY-----\n{KEY}"}},["{KEY}",["-----END PRIVATE KEY-----"]]]}}"#
            ),
            format!(r#"{{"k":"-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: x","z":"{KEY}"}}"#)
                .replace(KEY, "y"),
        ] {
            let out = redacted(&json);
            let value: serde_json::Value = serde_json::from_str(&out)?;
            assert_eq!(
                value.as_object().map(serde_json::Map::len),
                serde_json::from_str::<serde_json::Value>(&json)?
                    .as_object()
                    .map(serde_json::Map::len),
                "{out}"
            );
            assert!(!out.contains("MIICX"), "{out}");
        }
        Ok(())
    }

    #[test]
    fn many_headers_are_redacted_in_linear_time() {
        let text = "-----BEGIN PRIVATE KEY-----\n".repeat(40_000);
        let started = std::time::Instant::now();
        let (out, count) = redact_private_keys(&text);
        assert_eq!(count, 40_000);
        assert!(!out.contains("BEGIN"));
        assert!(started.elapsed() < std::time::Duration::from_secs(20));
    }
}
