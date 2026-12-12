//! Copy Code and Copy cURL. cURL is `buildCurlCommand` of React's `lib/messageActions.ts`
//! (every header in order, the exact body bytes); the other languages are the crate function
//! React's `generate_request_snippet_cmd` calls, with auth headers redacted as React asks.

use std::fmt::Write as _;

use penta_proxy::{ReplayRequest, SnippetLang, generate_request_snippet};

use crate::host::Detail;

/// The code formats of the select, in React's order (`CODE_SNIPPET_OPTIONS`).
pub const LANGS: [(SnippetLang, &str); 5] = [
    (SnippetLang::Curl, "cURL"),
    (SnippetLang::PythonRequests, "Python"),
    (SnippetLang::JsFetch, "JavaScript"),
    (SnippetLang::GoNetHttp, "Go"),
    (SnippetLang::Httpie, "HTTPie"),
];

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn one_line(value: &str) -> String {
    value
        .split(['\r', '\n'])
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn valid_method(m: &str) -> bool {
    let b = m.as_bytes();
    !b.is_empty()
        && b.len() <= 16
        && b[0].is_ascii_uppercase()
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'-')
}

/// A `printf` format that writes exactly `bytes`: printable ASCII as is, the rest as octal.
fn printf_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) && b != b'\'' && b != b'\\' && b != b'%' {
            out.push(b as char);
        } else {
            let _ = write!(out, "\\{b:03o}");
        }
    }
    out
}

/// `buildCurlCommand`: the request's method, headers in order (not Host, Content-Length or
/// pseudo-headers), its exact body, and its URL.
pub fn curl(d: &Detail) -> String {
    let method = d.record.method.trim().to_ascii_uppercase();
    let method = if valid_method(&method) {
        method
    } else {
        "GET".to_string()
    };
    let mut parts = vec![format!("curl --globoff -i -X {}", shell_quote(&method))];
    for (name, value) in d.request_headers.iter() {
        let key = name.replace(['\r', '\n'], "");
        let key = key.trim();
        if key.is_empty()
            || key.eq_ignore_ascii_case("host")
            || key.eq_ignore_ascii_case("content-length")
            || key.starts_with(':')
        {
            continue;
        }
        let clean = one_line(value);
        let header = if clean.is_empty() {
            format!("{key};")
        } else {
            format!("{key}: {clean}")
        };
        parts.push(format!("  -H {}", shell_quote(&header)));
    }
    let body = &d.request_body;
    if !body.is_empty() {
        match std::str::from_utf8(body).ok().filter(|t| !t.contains('\0')) {
            Some(text) => parts.push(format!("  --data-raw {}", shell_quote(text))),
            None => {
                parts[0] = format!("printf '{}' | {}", printf_bytes(body), parts[0]);
                parts.push("  --data-binary @-".to_string());
            }
        }
    }
    parts.push(format!("  -- {}", shell_quote(one_line(&d.url).trim())));
    parts.join(" \\\n")
}

/// The request in `lang`; cURL as [`curl`], the others from the crate with auth redacted.
pub fn code(d: &Detail, lang: SnippetLang) -> String {
    if lang == SnippetLang::Curl {
        return curl(d);
    }
    let req = ReplayRequest {
        method: d.record.method.clone(),
        url: d.url.clone(),
        headers: d.request_headers.clone(),
        body: d.request_body.clone(),
    };
    generate_request_snippet(&req, lang, true)
}
