//! Multi-language HTTP Request Code Snippet Generator (`curl`, Python `requests`,
//! JavaScript `fetch`, Go `net/http`, and `HTTPie`) with optional auth header redaction.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use url::Url;

use crate::replay::ReplayRequest;

const MAX_METHOD_LEN: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnippetLang {
    Curl,
    PythonRequests,
    JsFetch,
    GoNetHttp,
    Httpie,
}

/// Generate a cleanly escaped client snippet reproducing `req` in `lang`.
#[must_use]
pub fn generate_request_snippet(
    req: &ReplayRequest,
    lang: SnippetLang,
    redact_auth: bool,
) -> String {
    let method = sanitize_http_method(&req.method);
    let url = if redact_auth {
        scrub_url_userinfo(&req.url)
    } else {
        req.url.clone()
    };
    let body_str = String::from_utf8_lossy(&req.body).into_owned();
    let headers: Vec<(String, String)> = req
        .headers
        .iter()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("host") && !k.eq_ignore_ascii_case("content-length")
        })
        .map(|(k, v)| {
            let val = if redact_auth && is_sensitive_header(k) {
                "<REDACTED>".to_string()
            } else {
                v.to_string()
            };
            (k.to_string(), val)
        })
        .collect();

    match lang {
        SnippetLang::Curl => {
            let mut parts = vec![format!("curl -i -g -X '{}'", shell_escape(&method))];
            for (k, v) in &headers {
                parts.push(format!(
                    "  -H '{}: {}'",
                    shell_escape(&shell_line(k)),
                    shell_escape(&shell_line(v))
                ));
            }
            if !body_str.is_empty() {
                if pastes_as_typed(&body_str) {
                    parts.push(format!("  --data-raw '{}'", shell_escape(&body_str)));
                } else {
                    parts[0] = format!("{} | {}", printf_command(&req.body), parts[0]);
                    parts.push("  --data-binary @-".to_string());
                }
            }
            parts.push(format!("  -- '{}'", shell_escape(&shell_line(&url))));
            parts.join(" \\\n")
        }
        SnippetLang::PythonRequests => {
            let mut out = String::from("import requests\n\n");
            let _ = writeln!(out, "url = {}", python_string_literal(&url));
            out.push_str("headers = {\n");
            for (k, v) in &headers {
                let _ = writeln!(
                    out,
                    "    {}: {},",
                    python_string_literal(k),
                    python_string_literal(v)
                );
            }
            out.push_str("}\n");
            let method_lit = python_string_literal(&method);
            if body_str.is_empty() {
                let _ = writeln!(
                    out,
                    "resp = requests.request({method_lit}, url, headers=headers, timeout=15)"
                );
            } else {
                let _ = writeln!(out, "data = {}", python_string_literal(&body_str));
                let _ = writeln!(
                    out,
                    "resp = requests.request({method_lit}, url, headers=headers, data=data, timeout=15)"
                );
            }
            out.push_str("print(resp.status_code, resp.text)\n");
            out
        }
        SnippetLang::JsFetch => {
            let mut out = format!("const res = await fetch({}, {{\n", js_string_literal(&url));
            let _ = writeln!(out, "  method: {},", js_string_literal(&method));
            if !headers.is_empty() {
                out.push_str("  headers: {\n");
                for (k, v) in &headers {
                    let _ = writeln!(
                        out,
                        "    {}: {},",
                        js_string_literal(k),
                        js_string_literal(v)
                    );
                }
                out.push_str("  },\n");
            }
            if !body_str.is_empty() {
                let _ = writeln!(out, "  body: {},", js_string_literal(&body_str));
            }
            out.push_str("});\nconsole.log(res.status, await res.text());\n");
            out
        }
        SnippetLang::GoNetHttp => {
            let mut out =
                String::from("package main\n\nimport (\n\t\"fmt\"\n\t\"io\"\n\t\"net/http\"\n");
            if !body_str.is_empty() {
                out.push_str("\t\"strings\"\n");
            }
            out.push_str(")\n\nfunc main() {\n");
            let method_lit = go_string_literal(&method);
            let url_lit = go_string_literal(&url);
            if body_str.is_empty() {
                let _ = writeln!(
                    out,
                    "\treq, _ := http.NewRequest({method_lit}, {url_lit}, nil)"
                );
            } else {
                let _ = writeln!(
                    out,
                    "\treq, _ := http.NewRequest({method_lit}, {url_lit}, strings.NewReader({}))",
                    go_string_literal(&body_str)
                );
            }
            for (k, v) in &headers {
                let _ = writeln!(
                    out,
                    "\treq.Header.Set({}, {})",
                    go_string_literal(k),
                    go_string_literal(v)
                );
            }
            out.push_str(
                "\tresp, err := http.DefaultClient.Do(req)\n\tif err != nil { panic(err) }\n\tdefer resp.Body.Close()\n\tbody, _ := io.ReadAll(resp.Body)\n\tfmt.Println(resp.StatusCode, string(body))\n}\n",
            );
            out
        }
        SnippetLang::Httpie => {
            let mut parts = vec![format!(
                "http -- '{}' '{}'",
                shell_escape(&method),
                shell_escape(&shell_line(&url))
            )];
            for (k, v) in &headers {
                // HTTPie splits an item at its first separator, so a name that is not a plain
                // token could turn the item into a data field or a file upload.
                if !is_header_token(k) {
                    continue;
                }
                let v = shell_line(v);
                // A token may hold a quote or a backtick, so the name is escaped as well.
                let k = shell_escape(k);
                parts.push(if v.is_empty() {
                    format!("  '{k};'")
                } else {
                    // The space keeps a value that starts with `@` a value: `Name:@path` sends
                    // the file at that path.
                    format!("  '{k}: {}'", shell_escape(&v))
                });
            }
            if body_str.is_empty() {
                parts.join(" \\\n")
            } else if pastes_as_typed(&body_str) {
                format!(
                    "printf '%s' '{}' | \\\n{}",
                    shell_escape(&body_str),
                    parts.join(" \\\n")
                )
            } else {
                format!(
                    "{} | \\\n{}",
                    printf_command(&req.body),
                    parts.join(" \\\n")
                )
            }
        }
    }
}

/// Restrict HTTP method to a safe RFC 9110 `tchar` token subset with no shell metacharacters.
fn sanitize_http_method(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.is_empty()
        && trimmed.len() <= MAX_METHOD_LEN
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'~'))
    {
        trimmed.to_ascii_uppercase()
    } else {
        "GET".to_string()
    }
}

fn scrub_url_userinfo(raw_url: &str) -> String {
    if let Ok(mut parsed) = Url::parse(raw_url) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let had_password = parsed.password().is_some();
            let _ = parsed.set_username("REDACTED");
            let _ = parsed.set_password(if had_password { Some("REDACTED") } else { None });
            return parsed.into();
        }
        return raw_url.to_string();
    }
    if let Some((scheme, rest)) = raw_url.split_once("://") {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, suffix) = rest.split_at(auth_end);
        if let Some((_, host_part)) = authority.rsplit_once('@') {
            return format!("{scheme}://REDACTED@{host_part}{suffix}");
        }
    }
    raw_url.to_string()
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization"
            | "proxy-authorization"
            | "cookie"
            | "set-cookie"
            | "x-api-key"
            | "api-key"
            | "apikey"
            | "x-secret"
            | "session-id"
            | "x-session-id"
    ) || lower.starts_with("x-csrf-")
        || lower.starts_with("x-xsrf-")
        || lower.contains("token")
        || lower.contains("secret")
        || lower.contains("api-key")
        || lower.contains("apikey")
        || lower.contains("session")
        || lower.contains("csrf")
        || lower.contains("xsrf")
        || lower.contains("password")
        || lower.contains("credential")
}

/// `raw` for the inside of a single-quoted shell word. A quote leaves the quotes, as every
/// shell reads it; so does a backslash, which fish takes as an escape even between single
/// quotes (`\'` would be a quote there, and end the word one quote early).
#[must_use]
pub fn shell_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '\'' => out.push_str("'\\''"),
            '\\' => out.push_str("'\"\\\\\"'"),
            c => out.push(c),
        }
    }
    out
}

/// Whether pasting `text` into a terminal types it and nothing else. Quoting stops the shell
/// from expanding a text, not the line editor from obeying a control character in it: a pasted
/// Ctrl-U erases the line typed so far, and what follows runs as a command of its own.
#[must_use]
pub fn pastes_as_typed(text: &str) -> bool {
    !text.chars().any(|c| c.is_control() && c != '\n')
}

/// `raw` as one line with no control characters, for a header value or a URL: each run of
/// them becomes one space.
#[must_use]
pub fn shell_line(raw: &str) -> String {
    raw.split(char::is_control)
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A `printf` command that writes exactly `bytes`: printable ASCII as is and the rest as
/// octal escapes, so the command holds no control character and no quote.
#[must_use]
pub fn printf_command(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 12);
    // `--`: a body that starts with `-` is a format, not an option.
    out.push_str("printf -- '");
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) && !matches!(b, b'\'' | b'\\' | b'%') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "\\{b:03o}");
        }
    }
    out.push('\'');
    out
}

/// An HTTP header name as RFC 9110 spells one (`token`).
fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn python_string_literal(s: &str) -> String {
    escape_unicode_string_literal(s)
}

fn go_string_literal(s: &str) -> String {
    escape_unicode_string_literal(s)
}

/// Emit a valid double-quoted string literal for Python 3 and Go (no Rust `\u{...}` escapes).
fn escape_unicode_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", u32::from(c));
            }
            c if c.is_ascii() => out.push(c),
            c if u32::from(c) <= 0xFFFF => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => {
                let _ = write!(out, "\\U{:08x}", u32::from(c));
            }
        }
    }
    out.push('"');
    out
}

/// Emit a valid double-quoted JavaScript/JSON string literal (UTF-16 surrogate pairs for non-BMP).
fn js_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            c if c.is_ascii_control() || matches!(c, '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c if c.is_ascii() => out.push(c),
            c if u32::from(c) <= 0xFFFF => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => {
                let mut units = [0_u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use penta_core::HeaderList;

    #[test]
    fn generates_snippets_across_all_five_languages_with_redaction() {
        let mut headers = HeaderList::new();
        headers.push("Authorization".to_string(), "Bearer secret-jwt".to_string());
        headers.push("Content-Type".to_string(), "application/json".to_string());
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://127.0.0.1:3000/api/invoices".to_string(),
            headers,
            body: b"{\"amount\":10}".to_vec(),
        };
        let py = generate_request_snippet(&req, SnippetLang::PythonRequests, true);
        assert!(py.contains("<REDACTED>"));
        assert!(!py.contains("secret-jwt"));
        assert!(generate_request_snippet(&req, SnippetLang::Curl, false).contains("secret-jwt"));
        assert!(
            generate_request_snippet(&req, SnippetLang::JsFetch, true).contains("await fetch(")
        );
        assert!(
            generate_request_snippet(&req, SnippetLang::GoNetHttp, true)
                .contains("http.NewRequest")
        );
        assert!(
            generate_request_snippet(&req, SnippetLang::Httpie, true).contains("http -- 'POST'")
        );
    }

    /// Requests an attacker's page can make the tester capture, then paste as a snippet.
    #[test]
    fn a_pasted_shell_snippet_types_only_itself() {
        let mut headers = HeaderList::new();
        headers.push("X-Trace".to_string(), "@~/.aws/credentials".to_string());
        headers.push("X-Edit".to_string(), "a\u{15}; id\u{0f}".to_string());
        headers.push("X=Field".to_string(), "v".to_string());
        headers.push("X-Empty".to_string(), String::new());
        let req = ReplayRequest {
            method: "POST".to_string(),
            url: "http://127.0.0.1:3000/a\u{15}b".to_string(),
            headers,
            body: b"-a\x15; touch /tmp/pwned\n'%\\".to_vec(),
        };
        for lang in [SnippetLang::Curl, SnippetLang::Httpie] {
            let out = generate_request_snippet(&req, lang, false);
            assert!(
                pastes_as_typed(&out),
                "{lang:?} holds a control character:\n{out}"
            );
            assert!(
                out.starts_with("printf -- '-a\\025; touch /tmp/pwned\\012\\047\\045\\134' | "),
                "{lang:?} does not write the body byte for byte:\n{out}"
            );
            assert!(out.contains("'http://127.0.0.1:3000/a b'"), "{out}");
        }
        let httpie = generate_request_snippet(&req, SnippetLang::Httpie, false);
        assert!(
            httpie.contains("'X-Trace: @~/.aws/credentials'"),
            "{httpie}"
        );
        assert!(!httpie.contains(":@"), "{httpie}");
        assert!(httpie.contains("'X-Edit: a ; id'"), "{httpie}");
        assert!(httpie.contains("'X-Empty;'"), "{httpie}");
        assert!(!httpie.contains("X=Field"), "{httpie}");
        let curl = generate_request_snippet(&req, SnippetLang::Curl, false);
        assert!(curl.contains("--data-binary @-"), "{curl}");
        assert!(curl.contains("-H 'X-Edit: a ; id'"), "{curl}");

        // A header name is a token, and a token may hold a quote, a backtick, `&` and `$`.
        let mut headers = HeaderList::new();
        headers.push("x'&touch$IFS.pwned&'".to_string(), "1".to_string());
        headers.push("y'`id`'".to_string(), String::new());
        headers.push("X-Back".to_string(), "\\';id #".to_string());
        let named = ReplayRequest {
            headers,
            body: Vec::new(),
            ..req.clone()
        };
        for lang in [SnippetLang::Curl, SnippetLang::Httpie] {
            let out = generate_request_snippet(&named, lang, false);
            assert_eq!(
                shell_words(&out)
                    .into_iter()
                    .filter(|w| w.contains("pwned") || w.contains("id"))
                    .collect::<Vec<_>>(),
                match lang {
                    SnippetLang::Httpie => vec![
                        "x'&touch$IFS.pwned&': 1".to_string(),
                        "y'`id`';".to_string(),
                        "X-Back: \\';id #".to_string(),
                    ],
                    _ => vec![
                        "x'&touch$IFS.pwned&': 1".to_string(),
                        "y'`id`': ".to_string(),
                        "X-Back: \\';id #".to_string(),
                    ],
                },
                "{lang:?} lets a header out of its quotes:\n{out}"
            );
        }

        // A plain text body stays readable.
        let plain = ReplayRequest {
            body: b"{\"a\":\n 1}".to_vec(),
            ..req
        };
        let curl = generate_request_snippet(&plain, SnippetLang::Curl, false);
        assert!(curl.contains("--data-raw '{\"a\":\n 1}'"), "{curl}");
    }

    /// The words a POSIX shell reads from `line`, for a line of plain, single-quoted and
    /// double-quoted parts with no expansions. Anything unquoted that a shell would act on
    /// (`;`, `&`, `|`, `` ` ``, `$`) fails the test: no snippet may hold one.
    fn shell_words(line: &str) -> Vec<String> {
        let mut words = Vec::new();
        let mut word: Option<String> = None;
        let mut chars = line.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\'' => {
                    let w = word.get_or_insert_with(String::new);
                    for q in chars.by_ref() {
                        if q == '\'' {
                            break;
                        }
                        w.push(q);
                    }
                }
                '"' => {
                    let w = word.get_or_insert_with(String::new);
                    while let Some(q) = chars.next() {
                        match q {
                            '"' => break,
                            '\\' => w.extend(chars.next()),
                            '$' | '`' => panic!("an expansion in double quotes: {line}"),
                            q => w.push(q),
                        }
                    }
                }
                '\\' => match chars.next() {
                    Some('\n') => {}
                    Some(q) => word.get_or_insert_with(String::new).push(q),
                    None => {}
                },
                c if c.is_whitespace() => words.extend(word.take()),
                ';' | '&' | '`' | '$' => panic!("`{c}` outside quotes: {line}"),
                c => word.get_or_insert_with(String::new).push(c),
            }
        }
        words.extend(word);
        words
    }

    #[test]
    fn sanitizes_shell_injection_in_http_method_and_adds_end_of_options() {
        for malicious in [
            "GET; rm -rf /",
            "POST | id",
            "GET & whoami",
            "GET$(id)",
            "GET`id`",
            "GET'\"",
            "GET\nwhoami",
            "",
        ] {
            let req = ReplayRequest {
                method: malicious.to_string(),
                url: "-K /etc/passwd".to_string(),
                headers: HeaderList::new(),
                body: Vec::new(),
            };
            let curl = generate_request_snippet(&req, SnippetLang::Curl, true);
            assert!(curl.starts_with("curl -i -g -X 'GET'"));
            assert!(curl.contains("-- '-K /etc/passwd'"));
            assert!(!curl.contains("rm -rf"));
            assert!(!curl.contains("whoami"));
            assert!(!curl.contains("$(id)"));

            let httpie = generate_request_snippet(&req, SnippetLang::Httpie, true);
            assert_eq!(httpie, "http -- 'GET' '-K /etc/passwd'");
        }
    }

    #[test]
    fn escapes_unicode_without_rust_braced_syntax_and_omits_unused_go_strings_import() {
        let mut headers = HeaderList::new();
        headers.push("X-Note".to_string(), "café 🔥\nline2".to_string());
        let get_req = ReplayRequest {
            method: "GET".to_string(),
            url: "https://example.com/search?q=🔥".to_string(),
            headers,
            body: Vec::new(),
        };

        let py = generate_request_snippet(&get_req, SnippetLang::PythonRequests, false);
        assert!(!py.contains("\\u{"));
        assert!(py.contains("\\U0001f525"));
        assert!(py.contains("\\u00e9"));

        let js = generate_request_snippet(&get_req, SnippetLang::JsFetch, false);
        assert!(!js.contains("\\u{"));
        assert!(js.contains("\\ud83d\\udd25"));

        let go_get = generate_request_snippet(&get_req, SnippetLang::GoNetHttp, false);
        assert!(!go_get.contains("\\u{"));
        assert!(go_get.contains("\\U0001f525"));
        assert!(
            !go_get.contains("\"strings\""),
            "Go GET snippet must not import unused strings package"
        );

        let mut post_req = get_req;
        post_req.method = "POST".to_string();
        post_req.body = b"payload".to_vec();
        let go_post = generate_request_snippet(&post_req, SnippetLang::GoNetHttp, false);
        assert!(go_post.contains("\"strings\""));
        assert!(go_post.contains("strings.NewReader(\"payload\")"));
    }

    #[test]
    fn redacts_expanded_sensitive_headers_and_url_userinfo() {
        let mut headers = HeaderList::new();
        for (k, v) in [
            ("Proxy-Authorization", "Basic cHJveHk6cGFzcw=="),
            ("Set-Cookie", "sid=supersecret"),
            ("X-CSRF-Protection", "csrf-123"),
            ("X-XSRF-Header", "xsrf-456"),
            ("X-Secret", "top-secret"),
            ("API-Key", "ak-live-999"),
            ("Session-ID", "sess-777"),
            ("Accept", "application/json"),
        ] {
            headers.push(k.to_string(), v.to_string());
        }
        let req = ReplayRequest {
            method: "GET".to_string(),
            url: "https://alice:hunter2@api.example.com/v1/account".to_string(),
            headers,
            body: Vec::new(),
        };

        let redacted = generate_request_snippet(&req, SnippetLang::Curl, true);
        for secret in [
            "cHJveHk6cGFzcw==",
            "supersecret",
            "csrf-123",
            "xsrf-456",
            "top-secret",
            "ak-live-999",
            "sess-777",
            "alice:hunter2",
            "hunter2",
        ] {
            assert!(
                !redacted.contains(secret),
                "secret '{secret}' leaked in redacted snippet: {redacted}"
            );
        }
        assert!(redacted.contains("https://REDACTED:REDACTED@api.example.com/v1/account"));
        assert!(redacted.contains("Accept: application/json"));

        let unredacted = generate_request_snippet(&req, SnippetLang::Curl, false);
        assert!(unredacted.contains("alice:hunter2@api.example.com"));
        assert!(unredacted.contains("ak-live-999"));
    }
}
