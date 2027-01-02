//! HTTP messages as the editors show them: a start line, `Name: value` header lines, a blank
//! line, then the body. Parsing takes LF or CRLF line breaks; serialising writes LF.

use std::fmt::Display;

use domain::HeaderList;

use crate::host::reason_phrase;

/// Why an editor's text is not an HTTP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    StatusLine,
    RequestLine,
    /// The header line (1-based, the start line is 1) with no colon.
    Header {
        line: usize,
    },
    /// The header line whose name is empty or holds a space.
    HeaderName {
        line: usize,
        name: String,
    },
}

impl ParseError {
    /// The sentence, from a window's or a handler's `format`.
    pub fn say(&self, format: impl Fn(&str, &[(&str, &dyn Display)]) -> String) -> String {
        match self {
            Self::StatusLine => format("http_text.error.status_line", &[]),
            Self::RequestLine => format("http_text.error.request_line", &[]),
            Self::Header { line } => format("http_text.error.header", &[("line", line)]),
            Self::HeaderName { line, name } => format(
                "http_text.error.header_name",
                &[("line", line), ("name", name)],
            ),
        }
    }
}

/// For `?` in a function whose error is shown as is: the sentence in the window's language, so
/// only on the UI thread.
impl From<ParseError> for String {
    fn from(error: ParseError) -> String {
        error.say(crate::i18n::format)
    }
}

/// A request as typed in an editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawRequest {
    pub method: String,
    /// The request target as typed: a path (`/a?b`), an absolute URL, `*` or an authority.
    pub target: String,
    pub version: String,
    pub headers: HeaderList,
    /// Everything after the blank line, line breaks as typed.
    pub body: String,
}

/// Parse a request: the request line `METHOD target HTTP/x`, header lines up to the first
/// blank line, then the body. Blank lines before the request line are skipped; without a blank
/// line the body is empty.
pub fn parse_request(text: &str) -> Result<RawRequest, ParseError> {
    read_request(text, text.split_inclusive('\n'), |line| {
        request_line(line.split_ascii_whitespace(), is_token)
    })
}

/// [`parse_request`] of a request whose conversion tags have not run: lines and the words of the
/// request line end where no tag is, and a tag may stand in the method.
pub fn parse_tagged_request(text: &str) -> Result<RawRequest, ParseError> {
    let (head, _) = head_and_body(text);
    read_request(text, proxy::tags::lines(head).into_iter(), |line| {
        request_line(proxy::tags::words(line).into_iter(), |method| {
            is_token(method) || proxy::tags::names_tag(method)
        })
    })
}

/// `body` with each line break as `\r\n`, as a request sent as it is typed has them.
pub fn crlf_body(body: &str) -> String {
    body.replace("\r\n", "\n").replace('\n', "\r\n")
}

/// The head of a request's text, through the blank line that ends it, and the body after it.
/// Blank lines before the request line are left out, as [`parse_request`] skips them.
pub fn head_and_body(text: &str) -> (&str, &str) {
    let text = text.trim_start_matches(['\r', '\n']);
    let mut used = 0;
    for line in text.split_inclusive('\n') {
        used += line.len();
        if trim_eol(line).is_empty() {
            break;
        }
    }
    text.split_at(used)
}

fn read_request<'a>(
    text: &'a str,
    lines: impl Iterator<Item = &'a str>,
    line: impl FnOnce(&'a str) -> Result<(&'a str, &'a str, &'a str), ParseError>,
) -> Result<RawRequest, ParseError> {
    let ((method, target, version), headers, body) = parse_message(text, lines, line)?;
    Ok(RawRequest {
        method: method.to_string(),
        target: target.to_string(),
        version: version.to_string(),
        headers,
        body: body.to_string(),
    })
}

/// A response as typed in an editor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawResponse {
    pub version: String,
    pub status: u16,
    pub headers: HeaderList,
    /// Everything after the blank line, line breaks as typed.
    pub body: String,
}

/// Parse a response: the status line `HTTP/x 200 Reason` (the reason may be left out), header
/// lines up to the first blank line, then the body, as [`parse_request`] does.
pub fn parse_response(text: &str) -> Result<RawResponse, ParseError> {
    let ((version, status), headers, body) =
        parse_message(text, text.split_inclusive('\n'), status_line)?;
    Ok(RawResponse {
        version: version.to_string(),
        status,
        headers,
        body: body.to_string(),
    })
}

/// The start line as `start` reads it, the headers up to the first blank line, and the body
/// after it. `lines` are those of `text`, each with its line break.
fn parse_message<'a, T>(
    text: &'a str,
    lines: impl Iterator<Item = &'a str>,
    start: impl FnOnce(&'a str) -> Result<T, ParseError>,
) -> Result<(T, HeaderList, &'a str), ParseError> {
    let text = text.trim_start_matches(['\r', '\n']);
    let mut lines = lines.skip_while(|line| trim_eol(line).is_empty());
    let line = lines.next().unwrap_or_default();
    let mut used = line.len();
    let first = start(trim_eol(line))?;
    let mut headers = HeaderList::new();
    let mut body = "";
    for (n, line) in lines.enumerate() {
        used += line.len();
        let line = trim_eol(line);
        if line.is_empty() {
            body = &text[used..];
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(ParseError::Header { line: n + 2 });
        };
        if name.is_empty() || name.contains(char::is_whitespace) {
            return Err(ParseError::HeaderName {
                line: n + 2,
                name: name.to_string(),
            });
        }
        headers.push(name, value.trim());
    }
    Ok((first, headers, body))
}

fn trim_eol(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

fn status_line(line: &str) -> Result<(&str, u16), ParseError> {
    let invalid = || ParseError::StatusLine;
    let mut parts = line.splitn(3, |c: char| c.is_ascii_whitespace());
    let (Some(version), Some(code)) = (parts.next(), parts.next()) else {
        return Err(invalid());
    };
    if !version.starts_with("HTTP/") || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let status: u16 = code.parse().map_err(|_| invalid())?;
    if !(100..=999).contains(&status) {
        return Err(invalid());
    }
    Ok((version, status))
}

fn is_token(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn request_line<'a>(
    mut parts: impl Iterator<Item = &'a str>,
    is_method: impl FnOnce(&str) -> bool,
) -> Result<(&'a str, &'a str, &'a str), ParseError> {
    let invalid = || ParseError::RequestLine;
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid());
    };
    if !is_method(method) || !version.starts_with("HTTP/") {
        return Err(invalid());
    }
    Ok((method, target, version))
}

/// The editor text of `request`, with what is unfit to show replaced: for a request somebody
/// else wrote.
pub fn request_text(request: &RawRequest) -> String {
    ui::text::sanitize_display(typed_request_text(request))
}

/// The editor text of a request the user wrote: it is sent again, so no character is replaced.
pub fn typed_request_text(request: &RawRequest) -> String {
    let mut out = format!(
        "{} {} {}\n",
        request.method, request.target, request.version
    );
    for (name, value) in request.headers.iter() {
        out.push_str(&format!("{name}: {value}\n"));
    }
    out.push('\n');
    out.push_str(&request.body);
    out
}

/// The editor text of a response: status line, headers, a blank line and `body`.
pub fn response_text(status: u16, version: &str, headers: &HeaderList, body: &str) -> String {
    let mut out = format!("{version} {status} {}", reason_phrase(status))
        .trim_end()
        .to_string();
    out.push('\n');
    for (name, value) in headers.iter() {
        out.push_str(&format!("{name}: {value}\n"));
    }
    out.push('\n');
    out.push_str(body);
    ui::text::sanitize_display(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn a_request_with_headers_and_body_parses() {
        let r =
            parse_request("POST /login?next=%2F HTTP/1.1\nHost: a.example\nX-Y:  z \n\n{\"a\":1}")
                .unwrap();
        assert_eq!(r.method, "POST");
        assert_eq!(r.target, "/login?next=%2F");
        assert_eq!(r.version, "HTTP/1.1");
        assert_eq!(r.headers.get_joined("host").as_deref(), Some("a.example"));
        assert_eq!(r.headers.get_joined("x-y").as_deref(), Some("z"));
        assert_eq!(r.body, "{\"a\":1}");
    }

    #[test]
    fn the_body_keeps_its_blank_lines_and_line_breaks() {
        let r = parse_request("POST / HTTP/1.1\r\nHost: a\r\n\r\nline 1\r\n\r\nline 3\n").unwrap();
        assert_eq!(r.body, "line 1\r\n\r\nline 3\n");
    }

    #[test]
    fn an_invalid_request_line_is_an_error() {
        for text in [
            "",
            "GET /",
            "GET / HTTP/1.1 extra",
            "GET / FTP/1.0",
            "G(T / HTTP/1.1",
        ] {
            assert!(parse_request(text).is_err(), "{text:?} parsed");
        }
    }

    #[test]
    fn a_line_that_is_not_a_header_is_an_error() {
        let err: String = parse_request("GET / HTTP/1.1\nHost: a\nnot a header\n\n")
            .unwrap_err()
            .into();
        assert!(err.starts_with("Line 3:"), "{err}");
        assert!(parse_request("GET / HTTP/1.1\nBad Name: a\n\n").is_err());
    }

    #[test]
    fn request_text_round_trips() {
        let text = "PUT /a HTTP/1.1\nHost: a\nContent-Type: text/plain\n\nx\n\ny";
        assert_eq!(request_text(&parse_request(text).unwrap()), text);
    }

    #[test]
    fn response_text_round_trips() {
        let text = "HTTP/1.1 200 OK\nLocation: http://a.example:8080/x\n\n<p>a</p>\n\n<p>b</p>";
        let r = parse_response(text).unwrap();
        assert_eq!(r.headers.get("location"), Some("http://a.example:8080/x"));
        assert_eq!(
            response_text(r.status, &r.version, &r.headers, &r.body),
            text
        );
    }

    #[test]
    fn a_request_keeps_the_characters_it_was_typed_with() {
        let text = "POST / HTTP/1.1\nHost: a.test\n\nx\u{200b}y\u{1}";
        assert_eq!(typed_request_text(&parse_request(text).unwrap()), text);
        assert!(!request_text(&parse_request(text).unwrap()).contains('\u{1}'));
    }
}
