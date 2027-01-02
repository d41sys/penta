//! From the editor's text to what a send puts on the wire, as `lib/repeater.ts` and
//! `lib/rawHttp.ts` do: the target origin, Content-Length kept in step with the body, the
//! exact bytes of a verbatim send, and the editor text of a request built from parts.

use domain::HeaderList;
use proxy::ReplayRequest;
use proxy::tags::{self, Piece, Place, TagError};

use crate::http_text::{RawRequest, crlf_body, head_and_body, parse_request, typed_request_text};

/// Exact body bytes of a request loaded from another tool, sent while the editor's body still
/// reads `text` (a compressed or binary body shows as decoded text or a note).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldBody {
    pub text: String,
    pub bytes: Vec<u8>,
}

/// Whether the editor's body `edited` is still the held `original` (line breaks may have
/// been normalised to LF by the editor), as `bodyTextUnedited`.
pub fn body_text_unedited(edited: &str, original: &str) -> bool {
    edited == original || edited == original.replace("\r\n", "\n").replace('\r', "\n")
}

/// The held bytes a send puts for the body of the editor's text `raw`: `None` once it is edited.
pub fn unedited_bytes(raw: &str, held: Option<&HeldBody>) -> Option<Vec<u8>> {
    let held = held?;
    body_text_unedited(head_and_body(raw).1, &held.text).then(|| held.bytes.clone())
}

/// `scheme://authority` of an absolute URL; the whole text when it has no scheme.
pub fn origin_of(url: &str) -> &str {
    let Some(at) = url.find("://") else {
        return url;
    };
    let rest = &url[at + 3..];
    let end = rest.find(['/', '?', '#']).map_or(url.len(), |i| at + 3 + i);
    &url[..end]
}

/// `scheme://host[:port]` of a target field, or `None` when it is not a bare HTTP(S) origin.
pub fn target_origin(target: &str) -> Option<String> {
    let target = target.trim();
    let target = target.strip_suffix('/').unwrap_or(target);
    let (scheme, authority) = target.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https")
        || authority.is_empty()
        || authority.contains(['/', '?', '#', '\\', '@'])
        || authority.contains(char::is_whitespace)
    {
        return None;
    }
    Some(format!("{scheme}://{authority}"))
}

/// What one press of Send puts on the wire.
#[derive(Debug, PartialEq, Eq)]
pub struct Prepared {
    pub request: ReplayRequest,
    /// The exact bytes to write, when Content-Length updates are off.
    pub raw: Option<Vec<u8>>,
    /// The editor text after Content-Length or Host was fixed; `None` when it is unchanged.
    pub text: Option<String>,
    /// How many conversion tags ran.
    pub tags: usize,
    /// The first tag that makes a new value each time.
    pub varies: Option<&'static str>,
}

impl Prepared {
    /// The head, its lines ending in `\r\n` with no blank line after them and its header names as
    /// typed, and the body.
    pub fn sent(&self) -> (String, &[u8]) {
        match &self.raw {
            Some(raw) => split_raw(raw),
            None => (head_of(&self.request, str::to_string), &self.request.body),
        }
    }

    /// [`Prepared::sent`] as it is on the wire.
    pub fn on_wire(&self) -> (String, &[u8]) {
        match &self.raw {
            Some(raw) => split_raw(raw),
            None => (wire_head(&self.request), &self.request.body),
        }
    }
}

fn split_raw(raw: &[u8]) -> (String, &[u8]) {
    let at = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let (head, body) = at.map_or((raw, &[][..]), |at| (&raw[..at], &raw[at + 4..]));
    (String::from_utf8_lossy(head).into_owned(), body)
}

/// The head of a request that is not sent as exact bytes: its header names go out in lower case.
pub fn wire_head(request: &ReplayRequest) -> String {
    head_of(request, str::to_ascii_lowercase)
}

/// The request line and headers of `request`, each line but the last ending in `\r\n`.
fn head_of(request: &ReplayRequest, name_of: fn(&str) -> String) -> String {
    let path = match &request.url[origin_of(&request.url).len()..] {
        "" => "/",
        path => path,
    };
    let mut head = format!("{} {path} HTTP/1.1", request.method);
    for (name, value) in request.headers.iter() {
        head.push_str(&format!("\r\n{}: {value}", name_of(name)));
    }
    head
}

/// What a tab, or one of its earlier sends, is sent from.
#[derive(Debug, Clone, Copy)]
pub struct Draft<'a> {
    pub text: &'a str,
    pub target: &'a str,
    pub auto_length: bool,
    /// Its conversion tags run ([`proxy::tags`]); otherwise they are text like any other.
    pub tags: bool,
    pub held: Option<&'a HeldBody>,
}

impl Draft<'_> {
    /// The request as it is sent now. Tags run first, so that everything after them (the URL,
    /// Host, Content-Length, scope) is worked out from what they made.
    pub fn prepare(self) -> Result<Prepared, String> {
        if !self.tags {
            return prepare(self.text, self.target, self.auto_length, self.held);
        }
        let (_, body) = head_and_body(self.text);
        if !self
            .held
            .is_some_and(|held| body_text_unedited(body, &held.text))
        {
            refuse_placeholder(body)?;
        }
        let filled = fill(self.text, self.held, !self.auto_length)
            .map_err(|e| crate::panes::editor::tags::say(&e))?;
        let parsed = parse_request(&filled.head)?;
        let no_host = !parsed.headers.contains("host");
        let length = BodyLength::of(&filled);
        let built = build(
            &filled.head,
            parsed,
            filled.body,
            self.target,
            self.auto_length,
            // Its line breaks were written when the tags ran.
            true,
        )?;
        // The editor keeps its tags: only Host and Content-Length change in it.
        let mut text =
            no_host.then(|| insert_host(self.text, &host_header(&built.request.url), true));
        if self.auto_length
            && let Some(next) = length.set_in(text.as_deref().unwrap_or(self.text))
        {
            text = Some(next);
        }
        Ok(Prepared {
            text,
            tags: filled.tags,
            varies: filled.varies,
            ..built
        })
    }
}

/// A request's text with its tags run.
#[derive(Debug)]
pub struct Filled {
    /// Through the blank line.
    pub head: String,
    pub body: Vec<u8>,
    pub tags: usize,
    pub varies: Option<&'static str>,
}

/// What the Content-Length in the editor's text is set to while its tags run.
#[derive(Debug, Clone, Copy)]
pub struct BodyLength {
    sent: usize,
    /// The head has a Content-Length once its tags ran.
    declared: bool,
    chunked: bool,
}

impl BodyLength {
    pub fn of(filled: &Filled) -> Self {
        let mut lines = filled.head.split('\n').skip(1);
        Self {
            sent: filled.body.len(),
            declared: lines.clone().any(|l| content_length_line(l).is_some()),
            chunked: lines.any(is_chunked),
        }
    }

    /// `raw` with this length. `None` when nothing changes, and when a tag makes the header or
    /// its value: what is typed in a tag stays.
    pub fn set_in(self, raw: &str) -> Option<String> {
        let (head, ..) = split_message(raw)?;
        let lines = tags::lines(head);
        let typed = lines
            .iter()
            .skip(1)
            .find(|l| content_length_line(l.trim_end_matches('\n')).is_some());
        let by_tag = match typed {
            Some(line) => line.contains("<@"),
            None => self.declared,
        };
        if self.chunked || by_tag {
            return None;
        }
        set_length(raw, &lines, self.sent)
    }
}

/// Run the tags of the editor's `text`. `crlf` writes the line breaks typed in the body as
/// `\r\n`, as a verbatim send does; what a tag makes keeps its own. A held body the editor
/// shows as something else than its bytes is sent as those bytes and holds no tag.
pub fn fill(text: &str, held: Option<&HeldBody>, crlf: bool) -> Result<Filled, TagError> {
    let (head, body) = head_and_body(text);
    let above = text.len() - body.len();
    let mut filled = tags::expand(&[Piece::Text(head)], Place::Head)?;
    let text_of = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
    let held = held.filter(|held| body_text_unedited(body, &held.text));
    let exact = held.filter(|held| held.bytes != held.text.as_bytes());
    let body = match (exact, held) {
        (Some(held), _) => {
            return Ok(Filled {
                head: text_of(filled.bytes),
                body: held.bytes.clone(),
                tags: filled.tags,
                varies: filled.varies,
            });
        }
        // The editor may have dropped the `\r` of its line breaks.
        (None, Some(held)) => held.text.as_str(),
        (None, None) => body,
    };
    let typed = match crlf && held.is_none() {
        true => std::borrow::Cow::Owned(crlf_body(body)),
        false => std::borrow::Cow::Borrowed(body),
    };
    let made = tags::expand(&[Piece::Text(&typed)], Place::Body).map_err(|e| TagError {
        line: e.line + text[..above].matches('\n').count(),
        ..e
    })?;
    filled.tags += made.tags;
    filled.varies = filled.varies.or(made.varies);
    Ok(Filled {
        head: text_of(filled.bytes),
        body: made.bytes,
        tags: filled.tags,
        varies: filled.varies,
    })
}

/// Turn the editor's `text` into a request for `target`: the request line's absolute URL wins,
/// else the target origin with the line's path. A missing Host header is filled from the URL.
/// With `auto_length` the Content-Length header follows the body; without, the text goes out
/// as typed (CRLF line breaks).
pub fn prepare(
    text: &str,
    target: &str,
    auto_length: bool,
    held: Option<&HeldBody>,
) -> Result<Prepared, String> {
    let parsed = parse_request(text)?;
    let held = held.filter(|held| body_text_unedited(&parsed.body, &held.text));
    let body = match held {
        Some(held) => held.bytes.clone(),
        None => {
            refuse_placeholder(&parsed.body)?;
            parsed.body.as_bytes().to_vec()
        }
    };
    build(text, parsed, body, target, auto_length, held.is_some())
}

/// The request of `text`, read as `parsed`, with `body` as its body.
fn build(
    text: &str,
    mut parsed: RawRequest,
    body: Vec<u8>,
    target: &str,
    auto_length: bool,
    exact: bool,
) -> Result<Prepared, String> {
    let url = request_url(&parsed.target, target)?;
    let mut changed = false;
    if !parsed.headers.contains("host") {
        parsed.headers.push("Host", host_header(&url));
        changed = true;
    }
    if !auto_length {
        let host = changed.then(|| host_header(&url));
        let raw = verbatim_bytes(text, host.as_deref(), &parsed, &body, exact);
        let text = changed.then(|| insert_host(text, &host_header(&url), false));
        return Ok(Prepared {
            request: ReplayRequest {
                method: parsed.method,
                url,
                headers: parsed.headers,
                body,
            },
            raw: Some(raw),
            text,
            tags: 0,
            varies: None,
        });
    }
    let length = body.len().to_string();
    let declared = parsed.headers.get_joined("content-length");
    // A body framed by Transfer-Encoding gets no Content-Length it did not have.
    let unframed = !body.is_empty() && !parsed.headers.contains("transfer-encoding");
    if declared.as_deref() != Some(length.as_str()) && (declared.is_some() || unframed) {
        parsed.headers.set("Content-Length", length);
        changed = true;
    }
    let text = changed.then(|| typed_request_text(&parsed));
    Ok(Prepared {
        request: ReplayRequest {
            method: parsed.method,
            url,
            headers: parsed.headers,
            body,
        },
        raw: None,
        text,
        tags: 0,
        varies: None,
    })
}

/// The absolute URL of a request target.
fn request_url(request_target: &str, target: &str) -> Result<String, String> {
    let lower = request_target.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return match target_origin(origin_of(request_target)) {
            Some(origin) => Ok(format!("{origin}{}", &request_target[origin.len()..])),
            None => Err(crate::i18n::text("repeater.target.bad_url")),
        };
    }
    let Some(origin) = target_origin(target) else {
        return Err(crate::i18n::text("repeater.target.need_origin"));
    };
    if !request_target.starts_with('/') {
        return Err(crate::i18n::text("repeater.target.bad_path"));
    }
    Ok(format!("{origin}{request_target}"))
}

/// The Host header for `url`: its authority without the scheme's default port.
fn host_header(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let default = if scheme == "https" { ":443" } else { ":80" };
    authority
        .strip_suffix(default)
        .unwrap_or(authority)
        .to_string()
}

/// `text` with the header `Host: host` added after the request line, the rest as typed. With
/// `tagged`, a line break inside a tag does not end that line.
fn insert_host(text: &str, host: &str, tagged: bool) -> String {
    let text = text.trim_start_matches(['\r', '\n']);
    let first = match tagged {
        true => tags::lines(text).first().copied(),
        false => text.split_inclusive('\n').next(),
    };
    match first.filter(|line| line.ends_with('\n')) {
        Some(line) => format!("{line}Host: {host}\n{}", &text[line.len()..]),
        None => format!("{text}\nHost: {host}\n\n"),
    }
}

/// Refuse to send the words the editor shows for a binary body whose bytes are gone.
fn refuse_placeholder(body: &str) -> Result<(), String> {
    let lost = body
        .trim()
        .strip_prefix("[Binary body, ")
        .and_then(|rest| rest.strip_suffix(" bytes]"))
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    match lost {
        true => Err(crate::i18n::text("repeater.body.lost")),
        false => Ok(()),
    }
}

/// The wire bytes of a verbatim send: the head lines as typed, each ending in CRLF, with
/// `host` added after the request line when given, a blank line, then the body. `exact` bytes
/// go out unchanged; a typed body has its line breaks written as CRLF.
fn verbatim_bytes(
    text: &str,
    host: Option<&str>,
    parsed: &RawRequest,
    body: &[u8],
    exact: bool,
) -> Vec<u8> {
    let text = text.trim_start_matches(['\r', '\n']);
    let mut head: Vec<String> = text
        .lines()
        .take_while(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    if let Some(host) = host {
        head.insert(1.min(head.len()), format!("Host: {host}"));
    }
    let mut out = head.join("\r\n").into_bytes();
    out.extend_from_slice(b"\r\n\r\n");
    if exact {
        out.extend_from_slice(body);
    } else {
        out.extend_from_slice(crlf_body(&parsed.body).as_bytes());
    }
    out
}

/// The head and body of a message: split at the first blank line (`\r?\n\r?\n`), with the
/// separator's byte range.
fn split_message(raw: &str) -> Option<(&str, &str, &str)> {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\n' {
            let mut j = i + 1;
            if bytes.get(j) == Some(&b'\r') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'\n') {
                let start = if i > 0 && bytes[i - 1] == b'\r' {
                    i - 1
                } else {
                    i
                };
                return Some((&raw[..start], &raw[start..=j], &raw[j + 1..]));
            }
        }
        i += 1;
    }
    None
}

/// `name` and the trailing `\r` of a `Content-Length` header line, as React's
/// `/^(content-length)[ \t]*:[^\r]*(\r?)$/i`.
fn content_length_line(line: &str) -> Option<(&str, &str)> {
    let name = line.get(..14)?;
    if !name.eq_ignore_ascii_case("content-length") {
        return None;
    }
    let rest = line[14..].trim_start_matches([' ', '\t']);
    let value = rest.strip_prefix(':')?;
    let (value, cr) = match value.strip_suffix('\r') {
        Some(v) => (v, "\r"),
        None => (value, ""),
    };
    (!value.contains('\r')).then_some((name, cr))
}

fn is_chunked(line: &str) -> bool {
    let Some(name) = line.get(..17) else {
        return false;
    };
    if !name.eq_ignore_ascii_case("transfer-encoding") {
        return false;
    }
    let rest = line[17..].trim_start_matches([' ', '\t']);
    rest.strip_prefix(':')
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

/// Set the request's Content-Length header to the UTF-8 byte length of its body
/// (`syncContentLength`): added when the body is non-empty and none exists; chunked requests
/// and text without a blank line are left as they are. `None` when nothing changes.
pub fn sync_content_length(raw: &str) -> Option<String> {
    let (head, _, body) = split_message(raw)?;
    if head.split('\n').skip(1).any(is_chunked) {
        return None;
    }
    let lines: Vec<&str> = head.split('\n').collect();
    set_length(raw, &lines, body.len())
}

/// `raw` with its Content-Length set to `length`; `lines` are those of its head, with or without
/// their line breaks.
fn set_length(raw: &str, lines: &[&str], length: usize) -> Option<String> {
    let (_, separator, body) = split_message(raw)?;
    let mut lines: Vec<String> = lines
        .iter()
        .map(|line| line.strip_suffix('\n').unwrap_or(line).to_string())
        .collect();
    match lines
        .iter()
        .skip(1)
        .position(|l| content_length_line(l).is_some())
    {
        None => {
            if length == 0 {
                return None;
            }
            // The last line's `\r` is part of the separator: it gets one of its own, and the
            // new line takes its place before the separator.
            if separator.starts_with('\r')
                && let Some(last) = lines.last_mut()
            {
                last.push('\r');
            }
            lines.push(format!("Content-Length: {length}"));
        }
        Some(at) => {
            let line = &lines[at + 1];
            let (name, cr) = content_length_line(line)?;
            let next = format!("{name}: {length}{cr}");
            if &next == line {
                return None;
            }
            lines[at + 1] = next;
        }
    }
    Some(format!("{}{separator}{body}", lines.join("\n")))
}

/// The length of an edited body as it is sent: every line of it ends in `\r\n`.
pub fn wire_len(body: &str) -> usize {
    let bytes = body.as_bytes();
    let bare = (0..bytes.len())
        .filter(|&i| bytes[i] == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
        .count();
    bytes.len() + bare
}

/// Declared and actual body length when they disagree (`contentLengthMismatch`); the actual
/// length is that of the body a verbatim send writes.
pub fn content_length_mismatch(raw: &str, held: Option<&HeldBody>) -> Option<(u64, usize)> {
    let (head, _, body) = split_message(raw)?;
    let actual = match held {
        Some(held) if body_text_unedited(body, &held.text) => held.bytes.len(),
        _ => wire_len(body),
    };
    length_mismatch(head, actual)
}

/// The length `head` declares and `actual`, when they disagree.
pub fn length_mismatch(head: &str, actual: usize) -> Option<(u64, usize)> {
    let line = head
        .split('\n')
        .skip(1)
        .find(|l| content_length_line(l).is_some())?;
    let declared: u64 = line.split(':').nth(1)?.trim().parse().ok()?;
    (declared != actual as u64).then_some((declared, actual))
}

/// The tab's target and editor text for a request given as parts (`draftFromRequest` and
/// `buildRawRequest`): `scheme://authority` is the target, the request line holds the path, and
/// a Host header is added when the headers have none.
pub fn draft_from_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &str,
) -> (String, String) {
    let lower = url.to_ascii_lowercase();
    let (target, host_port, path) = if lower.starts_with("http://") || lower.starts_with("https://")
    {
        let origin = origin_of(url);
        let host_port = origin.split_once("://").map_or("", |(_, h)| h);
        let rest = &url[origin.len()..];
        let path = rest.split('#').next().unwrap_or(rest);
        (origin.to_string(), host_port.to_string(), path.to_string())
    } else {
        (url.to_string(), String::new(), String::new())
    };
    let path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    let mut lines = vec![format!("{method} {path} HTTP/1.1")];
    if !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case("host")) {
        lines.push(format!("Host: {host_port}"));
    }
    lines.extend(headers.iter().map(|(n, v)| format!("{n}: {v}")));
    (target, format!("{}\n\n{body}", lines.join("\n")))
}

/// The request line's method of an editor text: its first word.
pub fn method_of(raw: &str) -> &str {
    let line = raw.trim_start_matches(['\r', '\n']);
    match line.find([' ', '\t']) {
        Some(at) if !line[..at].contains('\n') => &line[..at],
        _ => "",
    }
}

/// A request's headers as `(name, value)` pairs.
pub fn header_pairs(headers: &HeaderList) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn headers(p: &Prepared) -> Vec<(String, String)> {
        header_pairs(&p.request.headers)
    }

    #[test]
    fn a_path_goes_to_the_target_origin_and_host_is_filled() {
        let p = prepare(
            "GET /a?b=1 HTTP/1.1\n\n",
            "HTTPS://shop.example:443/",
            true,
            None,
        )
        .unwrap();
        assert_eq!(p.request.url, "https://shop.example:443/a?b=1");
        assert_eq!(p.request.method, "GET");
        assert_eq!(headers(&p), [("Host".into(), "shop.example".into())]);
        assert_eq!(
            p.text.as_deref(),
            Some("GET /a?b=1 HTTP/1.1\nHost: shop.example\n\n")
        );
        assert!(p.raw.is_none());
    }

    #[test]
    fn an_absolute_url_in_the_request_line_wins_over_the_target() {
        let p = prepare(
            "GET http://127.0.0.1:8080/x HTTP/1.1\nHost: lab\n\n",
            "https://other.example",
            true,
            None,
        )
        .unwrap();
        assert_eq!(p.request.url, "http://127.0.0.1:8080/x");
        assert_eq!(p.text, None);
        assert!(prepare("GET http:///x HTTP/1.1\n\n", "", true, None).is_err());
    }

    #[test]
    fn no_target_or_a_bad_path_is_an_error() {
        assert!(prepare("GET / HTTP/1.1\n\n", "", true, None).is_err());
        assert!(prepare("GET / HTTP/1.1\n\n", "example.com", true, None).is_err());
        assert!(prepare("GET / HTTP/1.1\n\n", "https://a.example/path", true, None).is_err());
        assert!(prepare("GET x HTTP/1.1\n\n", "https://a.example", true, None).is_err());
        assert!(prepare("nonsense", "https://a.example", true, None).is_err());
    }

    #[test]
    fn content_length_follows_the_body_on_send() {
        let text = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nab\r\n\r\ncd";
        let p = prepare(text, "http://a", true, None).unwrap();
        assert_eq!(p.request.body, b"ab\r\n\r\ncd");
        assert_eq!(p.request.headers.get("content-length"), Some("8"));
        assert_eq!(p.request.headers.get("transfer-encoding"), Some("chunked"));
        let chunked = "POST / HTTP/1.1\nHost: a\nTransfer-Encoding: chunked\n\n0\n\n";
        let p = prepare(chunked, "http://a", true, None).unwrap();
        assert!(!p.request.headers.contains("content-length"));
        assert_eq!(p.request.headers.get("transfer-encoding"), Some("chunked"));
        assert_eq!(p.text, None);
        let empty = prepare("GET / HTTP/1.1\nHost: a\n\n", "http://a", true, None).unwrap();
        assert!(!empty.request.headers.contains("content-length"));
    }

    #[test]
    fn with_updates_off_the_text_goes_out_as_typed() {
        let text = "POST /p HTTP/1.1\nhost: a\nContent-Length: 99\n\nx\ny";
        let p = prepare(text, "http://a:8080", false, None).unwrap();
        assert_eq!(
            p.raw.as_deref(),
            Some(&b"POST /p HTTP/1.1\r\nhost: a\r\nContent-Length: 99\r\n\r\nx\r\ny"[..])
        );
        assert_eq!(p.text, None);
        let missing = prepare("GET / HTTP/1.1\n\n", "http://a:8080", false, None).unwrap();
        assert_eq!(
            missing.raw.as_deref(),
            Some(&b"GET / HTTP/1.1\r\nHost: a:8080\r\n\r\n"[..])
        );
    }

    #[test]
    fn a_held_body_is_sent_while_its_text_is_unedited() {
        let held = HeldBody {
            text: "a\r\nb".into(),
            bytes: vec![0, 1, 2],
        };
        let text = "POST / HTTP/1.1\nHost: a\nContent-Length: 3\n\na\nb";
        let p = prepare(text, "http://a", true, Some(&held)).unwrap();
        assert_eq!(p.request.body, [0, 1, 2]);
        let edited = prepare(&format!("{text}!"), "http://a", true, Some(&held)).unwrap();
        assert_eq!(edited.request.body, b"a\nb!");
    }

    #[test]
    fn sync_content_length_matches_react() {
        assert_eq!(
            sync_content_length("POST / HTTP/1.1\nHost: a\n\nhello").as_deref(),
            Some("POST / HTTP/1.1\nHost: a\nContent-Length: 5\n\nhello")
        );
        assert_eq!(
            sync_content_length("POST / HTTP/1.1\r\ncontent-length : 1\r\n\r\néé").as_deref(),
            Some("POST / HTTP/1.1\r\ncontent-length: 4\r\n\r\néé")
        );
        assert_eq!(
            sync_content_length("POST / HTTP/1.1\r\nHost: a\r\n\r\nhi").as_deref(),
            Some("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi")
        );
        assert_eq!(sync_content_length("GET / HTTP/1.1\nHost: a\n\n"), None);
        assert_eq!(
            sync_content_length("POST / HTTP/1.1\nContent-Length: 2\n\nab"),
            None
        );
        assert_eq!(
            sync_content_length("POST / HTTP/1.1\nTransfer-Encoding: chunked\n\nab"),
            None
        );
        assert_eq!(sync_content_length("POST / HTTP/1.1\nHost: a"), None);
    }

    #[test]
    fn a_draft_from_parts() {
        let (target, raw) = draft_from_request(
            "POST",
            "https://a.test:8443/x?y=1#frag",
            &[("Accept".into(), "*/*".into())],
            "b",
        );
        assert_eq!(target, "https://a.test:8443");
        assert_eq!(
            raw,
            "POST /x?y=1 HTTP/1.1\nHost: a.test:8443\nAccept: */*\n\nb"
        );
        assert_eq!(method_of("  \nPUT /a HTTP/1.1"), "");
        assert_eq!(method_of("\nPUT /a HTTP/1.1"), "PUT");
    }

    #[test]
    fn an_unedited_body_keeps_its_line_ends_when_sent_as_typed() {
        let held = HeldBody {
            text: "a\nb".into(),
            bytes: b"a\nb".to_vec(),
        };
        let text = "POST / HTTP/1.1\nContent-Length: 3\n\na\nb";
        let p = prepare(text, "https://a.test", false, Some(&held)).unwrap();
        assert!(p.raw.unwrap().ends_with(b"\r\n\r\na\nb"));
    }

    #[test]
    fn the_words_of_a_binary_body_that_was_lost_are_not_sent() {
        let text = "POST / HTTP/1.1\n\n[Binary body, 300000 bytes]";
        assert!(prepare(text, "https://a.test", true, None).is_err());
    }
}
