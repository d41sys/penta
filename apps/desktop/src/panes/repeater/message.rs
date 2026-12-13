//! What the Response views show, as React's `HttpMessageView` and `CodeViewer` do: Pretty
//! (highlighted HTTP with a JSON body indented), Headers (start line and header table), Raw
//! (the text as is) and Hex (offset, 16 bytes, ASCII).

use crate::theme::Syntax;

/// One run of a line and its colour; `None` is the body text colour.
pub type Run = (Option<Syntax>, String);

/// The head and body of a message as React's `parseRawHttp` splits it: CRLF made LF, the
/// head up to the first blank line, header lines with a colon.
pub struct Parsed<'a> {
    pub start: &'a str,
    pub headers: Vec<(&'a str, &'a str)>,
    pub body: &'a str,
}

pub fn parse_http(normalized: &str) -> Parsed<'_> {
    let (head, body) = normalized.split_once("\n\n").unwrap_or((normalized, ""));
    let mut lines = head.split('\n');
    let start = lines.next().unwrap_or_default();
    let headers = lines
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| {
            let colon = l.find(':').filter(|&c| c > 0)?;
            Some((l[..colon].trim(), l[colon + 1..].trim()))
        })
        .collect();
    Parsed {
        start,
        headers,
        body,
    }
}

/// `text` indented two spaces per level when it is a JSON object or array (`tryPrettyJson`);
/// keys keep their order and values their spelling.
pub fn pretty_json(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    serde_json::from_str::<serde::de::IgnoredAny>(trimmed).ok()?;
    let mut out = String::with_capacity(trimmed.len() * 2);
    let mut depth = 0usize;
    let mut chars = trimmed.chars().peekable();
    let newline = |out: &mut String, depth: usize| {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                out.push('"');
                while let Some(s) = chars.next() {
                    out.push(s);
                    match s {
                        '\\' => {
                            if let Some(e) = chars.next() {
                                out.push(e);
                            }
                        }
                        '"' => break,
                        _ => {}
                    }
                }
            }
            '{' | '[' => {
                while chars.peek().is_some_and(|c| c.is_whitespace()) {
                    chars.next();
                }
                let close = if c == '{' { '}' } else { ']' };
                if chars.peek() == Some(&close) {
                    chars.next();
                    out.push(c);
                    out.push(close);
                } else {
                    out.push(c);
                    depth += 1;
                    newline(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                newline(&mut out, depth);
                out.push(c);
            }
            ',' => {
                out.push(',');
                newline(&mut out, depth);
            }
            ':' => out.push_str(": "),
            c if c.is_whitespace() => {}
            c => out.push(c),
        }
    }
    Some(out)
}

/// A JSON line in colours (`highlightJsonLine`): keys, strings, `true`/`false`/`null`,
/// numbers, and punctuation for the rest.
pub fn json_line(line: &str) -> Vec<Run> {
    let b = line.as_bytes();
    let mut runs: Vec<Run> = Vec::new();
    let mut plain = 0;
    let mut i = 0;
    let push = |runs: &mut Vec<Run>, s: Syntax, text: &str| {
        if !text.is_empty() {
            runs.push((Some(s), text.to_string()));
        }
    };
    let word = |i: usize| i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_');
    while i < b.len() {
        let (kind, end) = if b[i] == b'"' {
            let mut j = i + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            if j >= b.len() {
                i += 1;
                continue;
            }
            let end = j + 1;
            let mut k = end;
            while k < b.len() && b[k].is_ascii_whitespace() {
                k += 1;
            }
            if k < b.len() && b[k] == b':' {
                (Syntax::Key, end)
            } else {
                (Syntax::Str, end)
            }
        } else if let Some(kw) = ["true", "false", "null"]
            .into_iter()
            .find(|kw| line[i..].starts_with(kw))
            .filter(|kw| !(i > 0 && word(i - 1)) && !word(i + kw.len()))
        {
            (Syntax::Kw, i + kw.len())
        } else if b[i].is_ascii_digit()
            || (b[i] == b'-' && b.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            let mut j = i + 1;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j + 1 < b.len() && b[j] == b'.' && b[j + 1].is_ascii_digit() {
                j += 1;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
            }
            if j < b.len() && (b[j] == b'e' || b[j] == b'E') {
                let mut k = j + 1;
                if k < b.len() && (b[k] == b'+' || b[k] == b'-') {
                    k += 1;
                }
                if k < b.len() && b[k].is_ascii_digit() {
                    j = k;
                    while j < b.len() && b[j].is_ascii_digit() {
                        j += 1;
                    }
                }
            }
            (Syntax::Num, j)
        } else {
            i += 1;
            continue;
        };
        push(&mut runs, Syntax::Punct, &line[plain..i]);
        push(&mut runs, kind, &line[i..end]);
        i = end;
        plain = end;
    }
    push(&mut runs, Syntax::Punct, &line[plain..]);
    runs
}

/// The Pretty lines of a message (`highlightHttpLines`): the start line, `name: value`
/// headers, then after a blank line the body, a JSON body indented and coloured.
pub fn pretty_lines(raw: &str) -> Vec<Vec<Run>> {
    let normalized = raw.replace("\r\n", "\n");
    let parsed = parse_http(&normalized);
    let mut rows: Vec<Vec<Run>> = Vec::new();
    if !parsed.start.is_empty() {
        let mut parts = parsed.start.splitn(3, ' ');
        let first = parts.next().unwrap_or_default();
        let is_response = first.starts_with("HTTP");
        let mut row = vec![(
            Some(if is_response { Syntax::Kw } else { Syntax::Cmd }),
            first.to_string(),
        )];
        if let Some(second) = parts.next().filter(|s| !s.is_empty()) {
            row.push((None, " ".to_string()));
            row.push((
                Some(if is_response {
                    Syntax::Num
                } else {
                    Syntax::Url
                }),
                second.to_string(),
            ));
        }
        if let Some(rest) = parts.next().filter(|s| !s.is_empty()) {
            row.push((None, " ".to_string()));
            row.push((Some(Syntax::Comment), rest.to_string()));
        }
        rows.push(row);
    }
    for (name, value) in &parsed.headers {
        rows.push(vec![
            (Some(Syntax::Key), (*name).to_string()),
            (Some(Syntax::Punct), ": ".to_string()),
            (Some(Syntax::Val), (*value).to_string()),
        ]);
    }
    if !parsed.body.trim().is_empty() {
        rows.push(Vec::new());
        match pretty_json(parsed.body) {
            Some(formatted) => rows.extend(formatted.split('\n').map(json_line)),
            None => rows.extend(parsed.body.split('\n').map(|l| vec![(None, l.to_string())])),
        }
    }
    rows
}

/// The Raw lines: the text as it is, uncoloured.
pub fn raw_lines(raw: &str) -> Vec<Vec<Run>> {
    raw.split('\n')
        .map(|l| vec![(None, l.strip_suffix('\r').unwrap_or(l).to_string())])
        .collect()
}

/// Bytes the Hex view dumps at most (`MAX_HEX_DUMP_BYTES`).
pub const MAX_HEX_BYTES: usize = 16_384;

/// `00000000  50 4f 53 54 ...  |POST ...|` lines of at most [`MAX_HEX_BYTES`] of `bytes`
/// (`formatHexDump`).
pub fn hex_lines(bytes: &[u8]) -> Vec<String> {
    let shown = &bytes[..bytes.len().min(MAX_HEX_BYTES)];
    shown
        .chunks(16)
        .enumerate()
        .map(|(row, chunk)| {
            let mut hex = String::with_capacity(48);
            for i in 0..16 {
                if i == 8 {
                    hex.push(' ');
                }
                if i > 0 {
                    hex.push(' ');
                }
                match chunk.get(i) {
                    Some(b) => hex.push_str(&format!("{b:02x}")),
                    None => hex.push_str("  "),
                }
            }
            let ascii: String = chunk
                .iter()
                .map(|&b| {
                    if (0x20..=0x7e).contains(&b) {
                        char::from(b)
                    } else {
                        '.'
                    }
                })
                .collect();
            format!("{:08x}  {hex}  |{ascii}|", row * 16)
        })
        .collect()
}

/// The message as bytes: the head of `raw` up to and with its blank line, then the exact
/// body bytes (`messageBytes`).
pub fn message_bytes(raw: &str, body: &[u8]) -> Vec<u8> {
    let head_end = raw
        .find("\r\n\r\n")
        .map(|i| i + 4)
        .into_iter()
        .chain(raw.find("\n\n").map(|i| i + 2))
        .min()
        .unwrap_or(raw.len());
    let mut out = raw.as_bytes()[..head_end].to_vec();
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn flat(rows: &[Vec<Run>]) -> Vec<String> {
        rows.iter()
            .map(|r| r.iter().map(|(_, t)| t.as_str()).collect())
            .collect()
    }

    #[test]
    fn json_is_indented_in_its_own_order() {
        assert_eq!(
            pretty_json(r#" {"b":1,"a":[1, {"c":"x,}"}],"e":{},"f":[]} "#).unwrap(),
            "{\n  \"b\": 1,\n  \"a\": [\n    1,\n    {\n      \"c\": \"x,}\"\n    }\n  ],\n  \"e\": {},\n  \"f\": []\n}"
        );
        assert_eq!(pretty_json("{bad"), None);
        assert_eq!(pretty_json("12"), None);
    }

    #[test]
    fn json_lines_are_coloured() {
        let runs = json_line(r#"  "id": -1.5e3, "ok": true, "s": "a\"b""#);
        let kinds: Vec<_> = runs
            .iter()
            .filter(|(k, _)| *k != Some(Syntax::Punct))
            .map(|(k, t)| (*k, t.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (Some(Syntax::Key), "\"id\""),
                (Some(Syntax::Num), "-1.5e3"),
                (Some(Syntax::Key), "\"ok\""),
                (Some(Syntax::Kw), "true"),
                (Some(Syntax::Key), "\"s\""),
                (Some(Syntax::Str), r#""a\"b""#),
            ]
        );
        assert_eq!(
            flat(&[runs]),
            [r#"  "id": -1.5e3, "ok": true, "s": "a\"b""#]
        );
    }

    #[test]
    fn pretty_http() {
        let rows =
            pretty_lines("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":[1]}");
        assert_eq!(
            flat(&rows),
            [
                "HTTP/1.1 200 OK",
                "Content-Type: application/json",
                "",
                "{",
                "  \"a\": [",
                "    1",
                "  ]",
                "}"
            ]
        );
        assert_eq!(rows[0][0].0, Some(Syntax::Kw));
        let failed = pretty_lines("Request failed: policy denied replay");
        assert_eq!(failed[0][0], (Some(Syntax::Cmd), "Request".to_string()));
        assert_eq!(failed[0][2], (Some(Syntax::Url), "failed:".to_string()));
        assert_eq!(
            failed[0][4],
            (Some(Syntax::Comment), "policy denied replay".to_string())
        );
    }

    #[test]
    fn hex_dump_matches_react() {
        let lines = hex_lines(b"POST /a HTTP/1.1\r\nX");
        assert_eq!(
            lines,
            [
                "00000000  50 4f 53 54 20 2f 61 20  48 54 54 50 2f 31 2e 31  |POST /a HTTP/1.1|",
                "00000010  0d 0a 58                                          |..X|",
            ]
        );
        assert_eq!(hex_lines(&[0; MAX_HEX_BYTES + 1]).len(), MAX_HEX_BYTES / 16);
        assert_eq!(
            message_bytes("HTTP/1.1 200 OK\nA: b\n\ntext", &[0, 1]),
            b"HTTP/1.1 200 OK\nA: b\n\n\x00\x01"
        );
    }
}
