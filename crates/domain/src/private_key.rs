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
    /// What may come next in a key: an attribute line, or a line of data.
    item: Regex,
    /// The short last line of key data and the checksum PGP writes below it.
    tail: Regex,
    /// Nothing but what stands between the lines of a key.
    decoration: Regex,
    /// A full line of a key among other text, after the escape it may start with.
    line: Regex,
    /// A short padded line, likewise.
    padded: Regex,
    /// The short last line of a key: the one above the footer's.
    last_line: Regex,
}

static PATTERNS: LazyLock<Option<Patterns>> = LazyLock::new(|| {
    let build = |pattern: &str| Regex::new(pattern).ok();
    Some(Patterns {
        header: build(r"-----BEGIN (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----")?,
        footer: build(r"-----END (?:[A-Z0-9]{1,16} ){0,3}PRIVATE KEY(?: BLOCK)?-----")?,
        // A quote ends a JSON value too: only a full line of key data is followed past one.
        item: build(&format!(
            r"^(?:{BREAK}(?:{ATTRIBUTE}|(?<data>(?:[A-Za-z0-9+/=]|\\/){{16,}}))|{LITERAL_BREAK}(?<full>(?:[A-Za-z0-9+/=]|\\/){{40,}}|[A-Za-z0-9+/]{{0,14}}[0-9][A-Za-z0-9+/]{{0,14}}={{1,2}}))"
        ))?,
        tail: build(&format!(
            r"^(?:{BREAK}[A-Za-z0-9+/]{{1,39}}={{0,2}})?(?:{BREAK}=[A-Za-z0-9+/]{{4}})?"
        ))?,
        decoration: build(&format!(r"^{LITERAL_BREAK}$"))?,
        line: build(r"(?<escape>\\+(?:[nrt]|u[0-9A-Fa-f]{4}))?(?:[A-Za-z0-9+/=]|\\/){40,}")?,
        padded: build(
            r"(?<escape>\\+(?:[nrt]|u[0-9A-Fa-f]{4}))?[A-Za-z0-9+/]*[0-9][A-Za-z0-9+/]*={1,2}",
        )?,
        last_line: build(
            r#"(?<escape>\\+(?:[nrt]|u[0-9A-Fa-f]{4}))?[A-Za-z0-9+/=]{1,39}(?<after>["'},;+\\ ]*(?:\\[nr]|\r?\n)[^\r\n\\]{0,200})$"#,
        )?,
    })
});

/// Whether what stands before a run of key data lets it be a line of its own, and not part of
/// a name, a path or a call in code.
fn starts_alone(before: &str) -> bool {
    before
        .chars()
        .next_back()
        .is_none_or(|c| c.is_whitespace() || "\"'`>|:#*,[{-".contains(c))
}

/// [`starts_alone`], for what stands after the run. Key data that was cut off ends in `...`.
fn ends_alone(after: &str) -> bool {
    cut_off(after)
        || after
            .chars()
            .next()
            .is_none_or(|c| c.is_whitespace() || "\"'`<\\,]}".contains(c))
}

fn cut_off(after: &str) -> bool {
    after.starts_with("...") || after.starts_with('…')
}

/// How much of the start of `text` reads as a key: lines of data, with the attribute lines,
/// quotes and comment marks around them.
fn key_end(text: &str, item: &Regex) -> usize {
    let (mut at, mut end) = (0, 0);
    while let Some(found) = item.captures(&text[at..]) {
        let next = at + found.get(0).map_or(0, |m| m.end());
        if let Some(data) = found.name("data").or_else(|| found.name("full")) {
            if !ends_alone(&text[at + data.end()..]) {
                break;
            }
            // Attribute lines count only when data follows them.
            end = next;
        }
        at = next;
    }
    end
}

/// `span` with the lines of a key in it tagged, and everything else as it was.
fn tag_lines(span: &str, patterns: &Patterns) -> String {
    let tag_alone = |text: &str, pattern: &Regex| {
        pattern
            .replace_all(text, |found: &regex::Captures<'_>| {
                let whole = found.get(0).map_or(0..0, |m| m.range());
                let escape = found.name("escape").map_or("", |m| m.as_str());
                if (!escape.is_empty() || starts_alone(&text[..whole.start]))
                    && ends_alone(&text[whole.end..])
                {
                    format!("{escape}{TAG}")
                } else {
                    text[whole].to_string()
                }
            })
            .into_owned()
    };
    let lines = tag_alone(span, &patterns.line);
    // Short lines are taken only from a key that has full ones.
    if lines == span {
        return lines;
    }
    let mut lines = tag_alone(&lines, &patterns.padded);
    let short = patterns.last_line.captures(&lines).and_then(|found| {
        let whole = found.get(0)?;
        let escape = found.name("escape").map_or("", |m| m.as_str());
        let start = whole.start() + escape.len();
        let before = &lines[..whole.start()];
        // It is the line right after a full one.
        let since = &before[before.rfind(TAG)? + TAG.len()..];
        let breaks = since.matches('\n').count() + since.matches("\\n").count();
        let is_line = if escape.is_empty() {
            breaks == 1 && starts_alone(before)
        } else {
            breaks == 0
        };
        is_line.then(|| start..found.name("after").map_or(start, |m| m.start()))
    });
    if let Some(short) = short {
        lines.replace_range(short, TAG);
    }
    lines
}

/// `text` with every PEM or PGP private key replaced by a tag, and how many there were. Only
/// what reads as key data goes: any other text between a header and a footer stays, and then
/// just the lines of the key around it are tagged.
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
        let footer = patterns.footer.find(rest);
        let region = footer.map_or(rest, |f| &rest[..f.start()]);
        let mut at = key_end(region, &patterns.item);
        if let Some(tail) = patterns.tail.find(&region[at..]) {
            let after = &region[at + tail.end()..];
            // After full lines a short one belongs to the key; a short first one only when it
            // says it was cut off.
            let ends = footer.is_some() || after.trim().is_empty() || cut_off(after);
            if (at > 0 && ends_alone(after) && ends) || (!tail.is_empty() && cut_off(after)) {
                at += tail.end();
            }
        }
        match footer {
            Some(footer) if patterns.decoration.is_match(&region[at..]) => kept += footer.end(),
            Some(_) => {
                out.push_str(&tag_lines(&region[at..], patterns));
                kept += region.len();
            }
            None => kept += at,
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
    fn code_between_two_markers_is_shown_whatever_it_looks_like() {
        for code in [
            // Names long enough to read as key data by their characters alone.
            "// -----BEGIN PRIVATE KEY-----\nexecSyncBackdoorPayload_now();\nchild_process_spawn_shell_x\n// -----END PRIVATE KEY-----",
            "# -----BEGIN RSA PRIVATE KEY-----\n/usr/local/bin/evil-tool\n# -----END RSA PRIVATE KEY-----",
            // Markers with no key, and no footer.
            "x = '-----BEGIN PRIVATE KEY-----'\nexecuteAdministrativeBackdoorWithoutAuthentication()\n",
            "-----BEGIN PRIVATE KEY-----\nexecSyncBackdoorPayload(cmd)\n",
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\nrm -rf /",
        ] {
            let header = "-----BEGIN ";
            let start = code.find(header).unwrap_or(0);
            let end = start + code[start..].find("KEY-----").unwrap_or(0) + "KEY-----".len();
            let mut expected = format!("{}{TAG}{}", &code[..start], &code[end..]);
            // With nothing between them, the two markers go together.
            expected = expected.replace(&format!("{TAG}\n-----END PRIVATE KEY-----"), TAG);
            assert_eq!(redacted(code), expected);
        }
    }

    #[test]
    fn key_data_mixed_with_code_leaves_the_code() {
        let text = format!(
            "-----BEGIN PRIVATE KEY-----\n{KEY}\nexecSync(payload);\n// {KEY}\nexfiltrateEverything();\n-----END PRIVATE KEY-----"
        );
        assert_eq!(
            redacted(&text),
            format!(
                "{TAG}\nexecSync(payload);\n// {TAG}\nexfiltrateEverything();\n-----END PRIVATE KEY-----"
            )
        );
    }

    #[test]
    fn a_name_in_the_next_string_is_no_line_of_the_key() {
        let text = format!(
            r#"["{}","apikey="]"#,
            concat!("-----BEGIN ", "PRIVATE KEY-----")
        );
        let (shown, _) = redact_private_keys(&text);
        assert!(shown.ends_with(r#"","apikey="]"#), "{shown}");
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
