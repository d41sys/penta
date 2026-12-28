//! A pasted curl command (bash or Windows cmd quoting, as browsers' "Copy as cURL" writes it)
//! made into a Repeater request: a port of React's `lib/curlImport.ts`.

/// What a body read from a file is refused with, as the tests see it.
#[cfg(test)]
const FILE_BODY_ERROR: &str = "file bodies are not supported";

fn file_body_error() -> String {
    crate::i18n::text("repeater.curl.err.file_body")
}

/// What a curl command asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlRequest {
    pub method: String,
    pub url: String,
    /// In command order; repeats stay separate lines except Cookie.
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlImport {
    pub request: CurlRequest,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Value,
    Skip,
    SkipValue,
}

fn long_option(name: &str) -> Option<Kind> {
    Some(match name {
        "--request" | "--header" | "--data" | "--data-ascii" | "--data-binary" | "--data-raw"
        | "--data-urlencode" | "--json" | "--cookie" | "--user" | "--user-agent" | "--referer"
        | "--url" | "--form" | "--form-string" | "--upload-file" => Kind::Value,
        "--compressed"
        | "--insecure"
        | "--silent"
        | "--show-error"
        | "--location"
        | "--include"
        | "--verbose"
        | "--globoff"
        | "--fail"
        | "--no-buffer"
        | "--progress-bar"
        | "--http1.0"
        | "--http1.1"
        | "--http2"
        | "--http2-prior-knowledge"
        | "--path-as-is"
        | "--location-trusted"
        | "--remote-name" => Kind::Skip,
        "--output" | "--max-time" | "--connect-timeout" | "--proxy" | "--proxy-user"
        | "--write-out" | "--retry" | "--retry-delay" | "--max-redirs" | "--cacert"
        | "--capath" | "--cert" | "--key" | "--resolve" | "--connect-to" | "--cookie-jar"
        | "--dump-header" | "--limit-rate" | "--config" => Kind::SkipValue,
        _ => return None,
    })
}

/// Short flags that change nothing about the request.
const SHORT_SKIP: &str = "ksSLivgfN#O";

/// Short options that take a value; `Some(None)` takes one that has no effect on the request.
fn short_value_option(letter: char) -> Option<Option<&'static str>> {
    Some(match letter {
        'X' => Some("--request"),
        'H' => Some("--header"),
        'd' => Some("--data"),
        'b' => Some("--cookie"),
        'u' => Some("--user"),
        'A' => Some("--user-agent"),
        'e' => Some("--referer"),
        'F' => Some("--form"),
        'T' => Some("--upload-file"),
        'o' | 'm' | 'x' | 'U' | 'w' | 'E' | 'c' | 'D' | 'K' => None,
        _ => return None,
    })
}

/// An ANSI-C escape at `text[i]` (just past the backslash): the decoded text and the index
/// after it.
fn read_ansi_c_escape(text: &[char], i: usize) -> (String, usize) {
    let ch = text.get(i).copied().unwrap_or('\0');
    let simple = match ch {
        'a' => Some('\x07'),
        'b' => Some('\x08'),
        'e' | 'E' => Some('\x1b'),
        'f' => Some('\x0c'),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'v' => Some('\x0b'),
        '\\' | '\'' | '"' | '?' => Some(ch),
        _ => None,
    };
    if let Some(c) = simple {
        return (c.to_string(), i + 1);
    }
    let hex = |max: usize| -> Option<(String, usize)> {
        let digits: String = text
            .iter()
            .skip(i + 1)
            .take(max)
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if digits.is_empty() {
            return None;
        }
        let code = u32::from_str_radix(&digits, 16).ok()?;
        let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
        Some((c.to_string(), i + 1 + digits.len()))
    };
    match ch {
        'x' => return hex(2).unwrap_or(("\\x".to_string(), i + 1)),
        'u' => return hex(4).unwrap_or(("\\u".to_string(), i + 1)),
        'U' => return hex(8).unwrap_or(("\\U".to_string(), i + 1)),
        _ => {}
    }
    let octal: String = text
        .iter()
        .skip(i)
        .take(3)
        .take_while(|c| ('0'..='7').contains(*c))
        .collect();
    if !octal.is_empty() {
        let code = u32::from_str_radix(&octal, 8).unwrap_or(0);
        let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
        return (c.to_string(), i + octal.chars().count());
    }
    let mut out = String::from("\\");
    if i < text.len() {
        out.push(ch);
    }
    (out, i + 1)
}

fn tokenize_posix(text: &str) -> Result<Vec<String>, String> {
    let t: Vec<char> = text.chars().collect();
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut i = 0;
    while i < t.len() {
        let ch = t[i];
        if ch == '\\' {
            match (t.get(i + 1), t.get(i + 2)) {
                (Some('\n'), _) => i += 2,
                (Some('\r'), Some('\n')) => i += 3,
                (next, _) => {
                    if let Some(&n) = next {
                        current.push(n);
                    }
                    in_token = true;
                    i += 2;
                }
            }
            continue;
        }
        if ch.is_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut current));
            }
            in_token = false;
            i += 1;
            continue;
        }
        in_token = true;
        if ch == '\'' {
            let end = t[i + 1..]
                .iter()
                .position(|&c| c == '\'')
                .ok_or_else(|| crate::i18n::text("repeater.curl.err.single_quote"))?;
            current.extend(&t[i + 1..i + 1 + end]);
            i += end + 2;
        } else if ch == '$' && t.get(i + 1) == Some(&'\'') {
            i += 2;
            loop {
                match t.get(i) {
                    None => return Err(crate::i18n::text("repeater.curl.err.ansi_quote")),
                    Some('\'') => break,
                    Some('\\') => {
                        let (decoded, next) = read_ansi_c_escape(&t, i + 1);
                        current.push_str(&decoded);
                        i = next;
                    }
                    Some(&c) => {
                        current.push(c);
                        i += 1;
                    }
                }
            }
            i += 1;
        } else if ch == '"' || (ch == '$' && t.get(i + 1) == Some(&'"')) {
            i += if ch == '$' { 2 } else { 1 };
            loop {
                let Some(&c) = t.get(i) else {
                    return Err(crate::i18n::text("repeater.curl.err.double_quote"));
                };
                if c == '"' {
                    break;
                }
                let next = t.get(i + 1).copied();
                if c == '\\' && next == Some('\n') {
                    i += 2;
                } else if let (true, Some(n @ ('$' | '`' | '"' | '\\'))) = (c == '\\', next) {
                    current.push(n);
                    i += 2;
                } else {
                    current.push(c);
                    i += 1;
                }
            }
            i += 1;
        } else {
            current.push(ch);
            i += 1;
        }
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// `^` followed by `\r?\n` at `t[i]`: the index after the line break.
fn caret_newline(t: &[char], i: usize) -> Option<usize> {
    if t.get(i) != Some(&'^') {
        return None;
    }
    let mut j = i + 1;
    if t.get(j) == Some(&'\r') {
        j += 1;
    }
    (t.get(j) == Some(&'\n')).then_some(j + 1)
}

fn line_break_at(t: &[char], i: usize) -> Option<usize> {
    let mut j = i;
    if t.get(j) == Some(&'\r') {
        j += 1;
    }
    (t.get(j) == Some(&'\n')).then_some(j + 1)
}

/// Windows cmd style ("Copy as cURL (cmd)"): `^` escapes the next character and `^` + newline
/// continues the line; Chrome writes newlines inside values as `^` + two newlines. The argument
/// layer then uses double quotes with `\"`, `\\` and `""` escapes.
fn tokenize_cmd(text: &str) -> Result<Vec<String>, String> {
    let t: Vec<char> = text.chars().collect();
    // The three passes of React's `replace` chain, in order.
    let mut pass1 = Vec::with_capacity(t.len());
    let mut i = 0;
    while i < t.len() {
        if let Some(j) = caret_newline(&t, i).and_then(|j| line_break_at(&t, j)) {
            pass1.push('\0');
            i = j;
        } else {
            pass1.push(t[i]);
            i += 1;
        }
    }
    let mut pass2 = Vec::with_capacity(pass1.len());
    i = 0;
    while i < pass1.len() {
        if let Some(j) = caret_newline(&pass1, i) {
            pass2.push(' ');
            i = j;
        } else {
            pass2.push(pass1[i]);
            i += 1;
        }
    }
    let mut u = Vec::with_capacity(pass2.len());
    i = 0;
    while i < pass2.len() {
        if pass2[i] == '^' && i + 1 < pass2.len() {
            u.push(pass2[i + 1]);
            i += 2;
        } else {
            u.push(pass2[i]);
            i += 1;
        }
    }
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quoted = false;
    i = 0;
    while i < u.len() {
        let ch = u[i];
        let next = u.get(i + 1).copied();
        if ch == '\\' && matches!(next, Some('"' | '\\')) {
            current.push(next.unwrap_or_default());
            in_token = true;
            i += 2;
        } else if ch == '"' {
            in_token = true;
            if quoted && next == Some('"') {
                current.push('"');
                i += 2;
            } else {
                quoted = !quoted;
                i += 1;
            }
        } else if !quoted && ch.is_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut current));
            }
            in_token = false;
            i += 1;
        } else {
            current.push(if ch == '\0' { '\n' } else { ch });
            in_token = true;
            i += 1;
        }
    }
    if quoted {
        return Err(crate::i18n::text("repeater.curl.err.double_quote"));
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Percent-encodes like curl: everything except ALPHA / DIGIT / `-._~`.
fn curl_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_encode_data(value: &str) -> Result<String, String> {
    let eq = value.find('=');
    let at = value.find('@');
    if let Some(at) = at
        && eq.is_none_or(|eq| at < eq)
    {
        return Err(file_body_error());
    }
    let Some(eq) = eq else {
        return Ok(curl_escape(value));
    };
    let name = &value[..eq];
    let encoded = curl_escape(&value[eq + 1..]);
    Ok(if name.is_empty() {
        encoded
    } else {
        format!("{name}={encoded}")
    })
}

fn no_file(value: &str) -> Result<&str, String> {
    if value.starts_with('@') {
        Err(file_body_error())
    } else {
        Ok(value)
    }
}

/// Header lines in command order. Repeats stay separate lines as curl sends them, except
/// Cookie, which RFC 6265 keeps on one line.
#[derive(Default)]
struct HeaderBag(Vec<(String, String)>);

impl HeaderBag {
    fn index(&self, name: &str) -> Option<usize> {
        self.0
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(name))
    }

    fn add(&mut self, name: &str, value: &str) {
        if name.eq_ignore_ascii_case("cookie")
            && let Some(at) = self.index(name)
        {
            self.0[at].1.push_str("; ");
            self.0[at].1.push_str(value);
            return;
        }
        self.0.push((name.to_string(), value.to_string()));
    }

    fn set_default(&mut self, name: &str, value: &str) {
        if self.index(name).is_none() {
            self.0.push((name.to_string(), value.to_string()));
        }
    }

    fn remove(&mut self, name: &str) {
        self.0.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
    }
}

#[derive(Default)]
struct Parse {
    warnings: Vec<String>,
    headers: HeaderBag,
    removed: Vec<String>,
    generated: Vec<(&'static str, String)>,
    cookies: Vec<String>,
    data: Vec<String>,
    urls: Vec<String>,
    json: bool,
    method: Option<String>,
    head: bool,
    get: bool,
    /// The body a leading `printf -- '…' |` pipes in, for `--data-binary @-`.
    stdin: Option<String>,
}

/// The bytes `printf -- '<format>'` writes for a format Copy as cURL makes: characters as
/// they are, `\NNN` octal escapes as their byte.
fn printf_bytes(format: &str) -> Vec<u8> {
    let bytes = format.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let digits = bytes[i + 1..]
                .iter()
                .take(3)
                .take_while(|b| (b'0'..=b'7').contains(b))
                .count();
            if digits > 0 {
                let code = bytes[i + 1..=i + digits]
                    .iter()
                    .fold(0u32, |n, b| n * 8 + u32::from(b - b'0'));
                out.push((code & 0xff) as u8);
                i += 1 + digits;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Split off the `printf -- '…' |` that Copy as cURL puts before a body holding control
/// characters: the body it pipes in, and the curl command after it.
fn piped_body(tokens: Vec<String>) -> Result<(Option<String>, Vec<String>), String> {
    if tokens.len() < 4 || tokens[0] != "printf" || tokens[1] != "--" || tokens[3] != "|" {
        return Ok((None, tokens));
    }
    let body = String::from_utf8(printf_bytes(&tokens[2]))
        .map_err(|_| crate::i18n::text("repeater.curl.err.binary_pipe"))?;
    Ok((Some(body), tokens[4..].to_vec()))
}

impl Parse {
    fn apply(&mut self, option: &str, value: &str) -> Result<(), String> {
        match option {
            "--data-binary" if value == "@-" && self.stdin.is_some() => {
                self.data.extend(self.stdin.clone());
            }
            "--request" => self.method = Some(value.trim().to_uppercase()),
            "--header" => {
                no_file(value)?;
                let colon = value.find(':');
                let semicolon = value.find(';');
                match (colon, semicolon) {
                    (None, Some(semi)) if semi > 0 && value[semi + 1..].trim().is_empty() => {
                        self.headers.add(value[..semi].trim(), "");
                    }
                    (Some(colon), _) if colon > 0 => {
                        let name = value[..colon].trim();
                        let header_value = value[colon + 1..].trim();
                        if header_value.is_empty() {
                            self.headers.remove(name);
                            self.removed.push(name.to_ascii_lowercase());
                        } else {
                            self.headers.add(name, header_value);
                        }
                    }
                    _ => self.warnings.push(crate::i18n::format(
                        "repeater.curl.warn.header",
                        &[("header", &value)],
                    )),
                }
            }
            "--data" | "--data-ascii" | "--data-binary" => {
                self.data.push(no_file(value)?.to_string());
            }
            "--data-raw" => self.data.push(value.to_string()),
            "--data-urlencode" => self.data.push(url_encode_data(value)?),
            "--json" => {
                self.json = true;
                let value = no_file(value)?;
                // curl concatenates repeated --json values without a separator.
                match self.data.last_mut() {
                    Some(last) => last.push_str(value),
                    None => self.data.push(value.to_string()),
                }
            }
            "--cookie" => {
                if value.contains('=') {
                    let v = value.trim();
                    let v = v.strip_suffix(';').unwrap_or(v);
                    self.cookies.push(v.to_string());
                } else {
                    self.warnings.push(crate::i18n::format(
                        "repeater.curl.warn.cookie_file",
                        &[("file", &value)],
                    ));
                }
            }
            "--user" => {
                let credentials = if value.contains(':') {
                    value.to_string()
                } else {
                    format!("{value}:")
                };
                let encoded = proxy::encode_body_b64(credentials.as_bytes());
                self.generated
                    .push(("Authorization", format!("Basic {encoded}")));
            }
            "--user-agent" => self.generated.push(("User-Agent", value.to_string())),
            "--referer" => self.generated.push((
                "Referer",
                value.strip_suffix(";auto").unwrap_or(value).to_string(),
            )),
            "--url" => self.urls.push(value.to_string()),
            "--form" | "--form-string" => self.warnings.push(crate::i18n::format(
                "repeater.curl.warn.form",
                &[("field", &value)],
            )),
            "--upload-file" => return Err(file_body_error()),
            _ => {}
        }
        Ok(())
    }
}

fn has_scheme(url: &str) -> bool {
    let Some((scheme, _)) = url.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
}

/// Whether the command uses Windows cmd quoting: a `^` line continuation or a `^"`.
fn cmd_style(text: &str) -> bool {
    let t: Vec<char> = text.chars().collect();
    (0..t.len()).any(|i| {
        caret_newline(&t, i).is_some()
            || (t[i] == '^' && t.get(i + 1) == Some(&'"') && (i == 0 || t[i - 1].is_whitespace()))
    })
}

/// Parse a curl command line into a Repeater request; an error says why it is unusable.
pub fn parse_curl(command: &str) -> Result<CurlImport, String> {
    let text = command.trim();
    if text.is_empty() {
        return Err(crate::i18n::text("repeater.curl.err.empty"));
    }
    let (stdin, tokens) = if cmd_style(text) {
        (None, tokenize_cmd(text)?)
    } else {
        piped_body(tokenize_posix(text)?)?
    };
    let program = tokens.first().map_or("", |t| {
        t.rfind(['\\', '/']).map_or(t.as_str(), |at| &t[at + 1..])
    });
    if !(program.eq_ignore_ascii_case("curl") || program.eq_ignore_ascii_case("curl.exe")) {
        return Err(crate::i18n::text("repeater.curl.err.not_curl"));
    }

    let mut p = Parse {
        stdin,
        ..Parse::default()
    };
    let mut end_of_options = false;
    let mut i = 1;
    while i < tokens.len() {
        let token = tokens[i].as_str();
        if end_of_options || !token.starts_with('-') || token == "-" {
            p.urls.push(token.to_string());
            i += 1;
            continue;
        }
        if token == "--" {
            end_of_options = true;
            i += 1;
            continue;
        }
        let take_value = |i: &mut usize, option: &str| -> Result<String, String> {
            *i += 1;
            tokens.get(*i).cloned().ok_or_else(|| {
                crate::i18n::format("repeater.curl.err.needs_value", &[("option", &option)])
            })
        };
        if token.starts_with("--") {
            match long_option(token) {
                Some(Kind::Value) => {
                    let value = take_value(&mut i, token)?;
                    p.apply(token, &value)?;
                }
                Some(Kind::SkipValue) => {
                    take_value(&mut i, token)?;
                }
                Some(Kind::Skip) => {}
                None if token == "--get" => p.get = true,
                None if token == "--head" => p.head = true,
                None => p.warnings.push(crate::i18n::format(
                    "repeater.curl.warn.option",
                    &[("option", &token)],
                )),
            }
            i += 1;
            continue;
        }
        // Short options can be bundled (-sSL) and take their value attached (-XPOST) or as
        // the next token.
        for (at, letter) in token.char_indices().skip(1) {
            if let Some(long) = short_value_option(letter) {
                let attached = &token[at + letter.len_utf8()..];
                let value = if attached.is_empty() {
                    take_value(&mut i, &format!("-{letter}"))?
                } else {
                    attached.to_string()
                };
                if let Some(long) = long {
                    p.apply(long, &value)?;
                }
                break;
            }
            match letter {
                'G' => p.get = true,
                'I' => p.head = true,
                l if SHORT_SKIP.contains(l) => {}
                l => p.warnings.push(crate::i18n::format(
                    "repeater.curl.warn.option",
                    &[("option", &format_args!("-{l}"))],
                )),
            }
        }
        i += 1;
    }

    let mut urls = std::mem::take(&mut p.urls).into_iter();
    let Some(first) = urls.next() else {
        return Err(crate::i18n::text("repeater.curl.err.no_url"));
    };
    let extra: Vec<String> = urls.collect();
    if !extra.is_empty() {
        p.warnings.push(crate::i18n::format(
            "repeater.curl.warn.extra_urls",
            &[("urls", &extra.join(", "))],
        ));
    }
    let mut url = if has_scheme(&first) {
        first.clone()
    } else {
        format!("http://{first}")
    };
    let lower = url.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(crate::i18n::format(
            "repeater.curl.err.scheme",
            &[("url", &first)],
        ));
    }

    for (name, value) in std::mem::take(&mut p.generated) {
        if !p.removed.iter().any(|r| r.eq_ignore_ascii_case(name)) {
            p.headers.set_default(name, &value);
        }
    }
    if !p.cookies.is_empty() {
        let joined = p.cookies.join("; ");
        p.headers.add("Cookie", &joined);
    }

    let mut body = p.data.join("&");
    if p.get {
        if !body.is_empty() {
            let base = url.split('#').next().unwrap_or(&url).to_string();
            let sep = if base.contains('?') { '&' } else { '?' };
            url = format!("{base}{sep}{body}");
        }
        body.clear();
    } else if !p.data.is_empty() {
        if p.json {
            p.headers.set_default("Content-Type", "application/json");
            p.headers.set_default("Accept", "application/json");
        } else {
            p.headers
                .set_default("Content-Type", "application/x-www-form-urlencoded");
        }
    }

    let default_method = if p.head {
        "HEAD"
    } else if p.get || p.data.is_empty() {
        "GET"
    } else {
        "POST"
    };
    Ok(CurlImport {
        request: CurlRequest {
            method: p.method.unwrap_or_else(|| default_method.to_string()),
            url,
            headers: p.headers.0,
            body,
        },
        warnings: p.warnings,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn h(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect()
    }

    fn header<'a>(r: &'a CurlRequest, name: &str) -> Option<&'a str> {
        r.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn req(cmd: &str) -> CurlRequest {
        parse_curl(cmd).unwrap().request
    }

    #[test]
    fn chrome_bash_get_with_cookies() {
        let out = parse_curl(
            "curl 'https://shop.example.com/rest/basket/6?lang=en' \\\n  -H 'accept: application/json, text/plain, */*' \\\n  -H 'authorization: Bearer eyJ.e30.sig' \\\n  -b 'language=en; token=eyJ.e30.sig' \\\n  -H 'sec-ch-ua: \"Chromium\";v=\"131\"' \\\n  --compressed",
        )
        .unwrap();
        assert!(out.warnings.is_empty());
        assert_eq!(
            out.request,
            CurlRequest {
                method: "GET".into(),
                url: "https://shop.example.com/rest/basket/6?lang=en".into(),
                headers: h(&[
                    ("accept", "application/json, text/plain, */*"),
                    ("authorization", "Bearer eyJ.e30.sig"),
                    ("sec-ch-ua", "\"Chromium\";v=\"131\""),
                    ("Cookie", "language=en; token=eyJ.e30.sig"),
                ]),
                body: String::new(),
            }
        );
    }

    #[test]
    fn json_post_keeps_the_body_exact() {
        let r = req(
            "curl 'https://a.test/login' -H 'content-type: application/json' --data-raw '{\"p\":\"x'\"'\"'y\"}'",
        );
        assert_eq!(r.method, "POST");
        assert_eq!(r.body, "{\"p\":\"x'y\"}");
    }

    #[test]
    fn ansi_c_quoting() {
        let r =
            req(r#"curl 'https://a.test/api' --data-raw $'{"note":"it\'s\nfine \u00e9 \x41"}'"#);
        assert_eq!(r.body, "{\"note\":\"it's\nfine é A\"}");
    }

    #[test]
    fn chrome_cmd_with_caret_escapes() {
        let command = [
            r#"curl ^"https://a.test/search?q=1^&r=^%^2F^" ^"#,
            r#"  -H ^"accept: */*^" ^"#,
            r#"  -H ^"content-type: application/json^" ^"#,
            r#"  --data-raw ^"^{^\^"name^\^":^\^"a b^\^",^\^"path^\^":^\^"C:^\^\^\^\x^\^"^}^""#,
        ]
        .join("\n");
        let out = parse_curl(&command).unwrap();
        assert!(out.warnings.is_empty());
        assert_eq!(out.request.url, "https://a.test/search?q=1&r=%2F");
        assert_eq!(
            out.request.headers,
            h(&[("accept", "*/*"), ("content-type", "application/json")])
        );
        assert_eq!(out.request.body, r#"{"name":"a b","path":"C:\\x"}"#);
        assert_eq!(out.request.method, "POST");
        assert_eq!(
            req("curl ^\"https://a.test/^\" --data-raw ^\"line1^\n\nline2^\"").body,
            "line1\nline2"
        );
    }

    #[test]
    fn firefox_windows_doubled_quotes() {
        let r = req(
            "curl.exe \"https://a.test/?q=50\"%\"25\" ^\n  -H \"X-Note: say \"\"hi\"\"\" ^\n  --compressed",
        );
        assert_eq!(r.url, "https://a.test/?q=50%25");
        assert_eq!(r.headers, h(&[("X-Note", "say \"hi\"")]));
    }

    #[test]
    fn data_forms() {
        assert_eq!(
            req("curl -d a=1 --data b=2 --data-ascii c=3 --data-binary 'd=4' http://a.test/f"),
            CurlRequest {
                method: "POST".into(),
                url: "http://a.test/f".into(),
                headers: h(&[("Content-Type", "application/x-www-form-urlencoded")]),
                body: "a=1&b=2&c=3&d=4".into(),
            }
        );
        assert_eq!(
            req("curl https://a.test --data-urlencode 'q=a b&c/d*!' --data-urlencode '=x y' --data-urlencode 'plain text'").body,
            "q=a%20b%26c%2Fd%2A%21&x%20y&plain%20text"
        );
        assert_eq!(
            req("curl -G https://a.test/s?x=1 -d q=shoes --data-urlencode 'tag=red hot'"),
            CurlRequest {
                method: "GET".into(),
                url: "https://a.test/s?x=1&q=shoes&tag=red%20hot".into(),
                headers: Vec::new(),
                body: String::new(),
            }
        );
        let json = req("curl --json '{\"a\":1}' https://a.test/api");
        assert_eq!(
            json.headers,
            h(&[
                ("Content-Type", "application/json"),
                ("Accept", "application/json")
            ])
        );
        assert_eq!(json.body, "{\"a\":1}");
    }

    #[test]
    fn generated_headers_yield_to_explicit_ones() {
        let r = req(
            "curl -u 'admin:s3cr3t' -A 'penta/1.0' -e 'https://ref.test/;auto' -b sid=1 -b 'lang=en' -H 'User-Agent: custom' https://a.test",
        );
        assert_eq!(
            r.headers,
            h(&[
                ("User-Agent", "custom"),
                ("Authorization", "Basic YWRtaW46czNjcjN0"),
                ("Referer", "https://ref.test/"),
                ("Cookie", "sid=1; lang=en"),
            ])
        );
        assert_eq!(
            header(&req("curl -u bob https://a.test"), "authorization"),
            Some("Basic Ym9iOg==")
        );
        assert_eq!(
            header(&req("curl -u 'ü:é' https://a.test"), "authorization"),
            Some("Basic w7w6w6k=")
        );
        assert_eq!(
            req("curl -H 'X-Empty;' -A ua -H 'User-Agent:' -H 'Accept:' https://a.test").headers,
            h(&[("X-Empty", "")])
        );
    }

    #[test]
    fn methods_and_short_flags() {
        assert_eq!(req("curl -I https://a.test").method, "HEAD");
        assert_eq!(req("curl --head https://a.test").method, "HEAD");
        assert_eq!(req("curl -X put -d x=1 https://a.test").method, "PUT");
        assert_eq!(req("curl -XDELETE https://a.test/1").method, "DELETE");
        let out = parse_curl("curl -sSLk -HX-Api-Key:abc -XPUT -dx=1 https://a.test").unwrap();
        assert!(out.warnings.is_empty());
        assert_eq!(out.request.method, "PUT");
        assert_eq!(header(&out.request, "x-api-key"), Some("abc"));
    }

    #[test]
    fn file_bodies_are_refused() {
        for cmd in [
            "curl -d @body.json https://a.test",
            "curl --data-binary @payload.bin https://a.test",
            "curl --data-urlencode name@file.txt https://a.test",
            "curl --json @data.json https://a.test",
            "curl -T upload.txt https://a.test",
            "curl -H @headers.txt https://a.test",
        ] {
            assert_eq!(parse_curl(cmd).unwrap_err(), FILE_BODY_ERROR, "{cmd}");
        }
        assert_eq!(
            req("curl --data-raw '@handle' https://a.test").body,
            "@handle"
        );
    }

    #[test]
    fn warnings() {
        let out = parse_curl(
            "curl --tcp-nodelay -Z -o out.html --max-time 5 --proxy http://127.0.0.1:8080 https://a.test/x",
        )
        .unwrap();
        assert_eq!(out.request.url, "https://a.test/x");
        assert_eq!(
            out.warnings,
            [
                "Ignored unknown option --tcp-nodelay",
                "Ignored unknown option -Z"
            ]
        );
        let out = parse_curl(
            "curl -b cookies.txt -F 'file=@a.png' https://a.test/one https://a.test/two",
        )
        .unwrap();
        assert_eq!(out.request.url, "https://a.test/one");
        assert_eq!(
            out.warnings,
            [
                "Ignored cookie file cookies.txt: cookie files are not supported",
                "Ignored multipart field file=@a.png: --form is not supported",
                "Imported only the first URL; ignored https://a.test/two",
            ]
        );
    }

    #[test]
    fn urls_and_quoting() {
        assert_eq!(
            req("curl --url https://a.test/u -s").url,
            "https://a.test/u"
        );
        assert_eq!(req("curl -- -weird.test/x").url, "http://-weird.test/x");
        assert_eq!(
            req("curl localhost:3000/api").url,
            "http://localhost:3000/api"
        );
        let r = req(r#"curl https://a.test/a\ b -H "X-Q: \"q\" \$HOME \n" -d hello\ world"#);
        assert_eq!(r.url, "https://a.test/a b");
        assert_eq!(header(&r, "X-Q"), Some(r#""q" $HOME \n"#));
        assert_eq!(r.body, "hello world");
    }

    #[test]
    fn copy_as_curl_reads_back_as_the_same_request() {
        let mut headers = domain::HeaderList::new();
        headers.push("Host", "a.test");
        headers.push("Content-Type", "text/plain");
        headers.push("X-Note", "it's \"quoted\" $HOME");
        headers.push("Content-Length", "99");
        let request = proxy::ReplayRequest {
            method: "PATCH".to_string(),
            url: "https://a.test/p?q=1&r=[2]".to_string(),
            headers,
            body: b"line 1\r\nit's line 2\n\\n $x".to_vec(),
        };
        let command = proxy::generate_request_snippet(&request, proxy::SnippetLang::Curl, false);
        let out = parse_curl(&command).unwrap();
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
        assert_eq!(
            out.request,
            CurlRequest {
                method: "PATCH".into(),
                url: "https://a.test/p?q=1&r=[2]".into(),
                headers: h(&[
                    ("Content-Type", "text/plain"),
                    ("X-Note", "it's \"quoted\" $HOME"),
                ]),
                body: "line 1\r\nit's line 2\n\\n $x".into(),
            }
        );
    }

    #[test]
    fn unusable_input() {
        assert_eq!(parse_curl("   ").unwrap_err(), "paste a curl command");
        assert!(
            parse_curl("wget https://a.test")
                .unwrap_err()
                .contains("must start with curl")
        );
        assert!(parse_curl("curl -s").unwrap_err().contains("no URL found"));
        assert_eq!(
            parse_curl("curl 'https://a.test").unwrap_err(),
            "unterminated single quote"
        );
        assert_eq!(parse_curl("curl -H").unwrap_err(), "-H needs a value");
        assert!(
            parse_curl("curl ftp://a.test/file")
                .unwrap_err()
                .contains("unsupported URL scheme")
        );
    }
}
