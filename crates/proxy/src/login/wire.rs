//! What a signed-in send puts on a request at the wire only, and what it takes off the answer.
//! What is recorded holds a marker (`[SESSION:alice]`) or a placeholder (`{{secret:password}}`).

use std::borrow::Cow;
use std::sync::LazyLock;

use domain::{HeaderList, is_credential_header, is_csrf_name};
use regex::Regex;
use serde_json::Value;
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::audit_config::TokenExtractor;
use crate::credential_names::{is_password_field, is_secret_field};
use crate::session_rules::set_request_cookie;

const MARKER_OPEN: &str = "[SESSION:";
/// [`MARKER_OPEN`] as `Url` writes it, in lower case.
const MARKER_ENCODED: &str = "%5bsession:";

pub(crate) type Secret = Zeroizing<String>;

/// The marker that stands for the session of the login `name`.
pub(crate) fn marker(name: &str) -> String {
    let name: String = name
        .chars()
        .filter(|c| !matches!(c, '[' | ']' | ';' | '\r' | '\n'))
        .collect();
    format!("{MARKER_OPEN}{name}]")
}

fn find_encoded(text: &str) -> Option<usize> {
    text.as_bytes()
        .windows(MARKER_ENCODED.len())
        .position(|w| w.eq_ignore_ascii_case(MARKER_ENCODED.as_bytes()))
}

/// Whether `text` holds a session marker, as written or percent-encoded.
pub(crate) fn text_has_marker(text: &str) -> bool {
    text.contains(MARKER_OPEN) || find_encoded(text).is_some()
}

/// Whether any part of a request holds a session marker, as written or percent-encoded.
pub(crate) fn holds_marker(url: &str, headers: &HeaderList, body: &[u8]) -> bool {
    text_has_marker(url)
        || headers.iter().any(|(_, value)| text_has_marker(value))
        || std::str::from_utf8(body).map_or_else(
            |_| {
                body.windows(MARKER_OPEN.len())
                    .any(|w| w == MARKER_OPEN.as_bytes())
            },
            text_has_marker,
        )
}

/// `text` without its markers.
pub(crate) fn without_markers(text: &str) -> String {
    let mut out = text.to_string();
    while let Some(at) = out.find(MARKER_OPEN) {
        let end = out[at..].find(']').map_or(out.len(), |end| at + end + 1);
        out.replace_range(at..end, "");
    }
    while let Some(at) = find_encoded(&out) {
        let rest = out[at..].to_ascii_lowercase();
        let end = rest.find("%5d").map_or(out.len(), |end| at + end + 3);
        out.replace_range(at..end, "");
    }
    out
}

/// Take the markers out of a request before it goes: a marker is never sent. A cookie or header
/// that holds one is left out, so that a session can fill its place.
pub(crate) fn strip_markers(url: &mut String, headers: &mut HeaderList, body: &mut Vec<u8>) {
    if text_has_marker(url) {
        *url = without_markers(url);
    }
    if headers.iter().any(|(_, value)| text_has_marker(value)) {
        *headers = headers
            .iter()
            .filter_map(|(name, value)| {
                if !text_has_marker(value) {
                    return Some((name.to_string(), value.to_string()));
                }
                if !name.eq_ignore_ascii_case("cookie") {
                    return None;
                }
                let kept: Vec<&str> = value
                    .split(';')
                    .map(str::trim)
                    .filter(|pair| !text_has_marker(pair))
                    .collect();
                (!kept.is_empty()).then(|| (name.to_string(), kept.join("; ")))
            })
            .collect();
    }
    if let Ok(text) = std::str::from_utf8(body)
        && text_has_marker(text)
    {
        *body = without_markers(text).into_bytes();
    }
}

/// Raw request bytes without their markers: a header line that holds one is left out.
pub(crate) fn strip_raw(raw: &[u8]) -> Cow<'_, [u8]> {
    if !raw
        .windows(MARKER_OPEN.len())
        .any(|w| w == MARKER_OPEN.as_bytes())
    {
        return Cow::Borrowed(raw);
    }
    let text = String::from_utf8_lossy(raw);
    let head_end = text.find("\r\n\r\n").map_or(text.len(), |at| at + 4);
    let (head, body) = text.split_at(head_end);
    let stripped = without_markers(body);
    let mut out = String::with_capacity(text.len());
    for (index, line) in head.split_inclusive('\n').enumerate() {
        if line.contains(MARKER_OPEN) {
            if index == 0 {
                out.push_str(&without_markers(line));
            }
            continue;
        }
        // A length that was right stays right; one set wrong on purpose stays as written.
        match line.split_once(':') {
            Some((name, value))
                if stripped.len() != body.len()
                    && name.eq_ignore_ascii_case("content-length")
                    && value.trim().parse() == Ok(body.len()) =>
            {
                out.push_str(name);
                out.push_str(&format!(": {}\r\n", stripped.len()));
            }
            _ => out.push_str(line),
        }
    }
    out.push_str(&stripped);
    Cow::Owned(out.into_bytes())
}

/// The session as one request takes it: only what goes on this request.
#[derive(Default)]
pub(crate) struct Overlay {
    pub marker: String,
    pub headers: Vec<(String, Secret)>,
    pub cookies: Vec<(String, Secret)>,
    /// Every value of the session, to scrub from the answer.
    pub scrub: Vec<Secret>,
    /// Cookies of the session, whose `Set-Cookie` in the answer is masked.
    pub cookie_names: Vec<String>,
    /// A credential the person typed stands where the session's would go.
    pub kept_typed: bool,
}

impl Overlay {
    /// Every slot the session would fill holds what the person typed: the answer is theirs.
    pub(crate) fn all_typed(&self) -> bool {
        self.kept_typed && !self.sends()
    }

    /// Whether anything of a session would go out.
    pub(crate) fn sends(&self) -> bool {
        !self.headers.is_empty() || !self.cookies.is_empty()
    }

    /// Put the values on the request that goes out, and the marker on the one recorded.
    pub(crate) fn put(&self, recorded: &mut HeaderList, wire: &mut HeaderList) {
        for (name, value) in &self.headers {
            wire.remove(name);
            wire.push(name.as_str(), value.as_str());
            recorded.remove(name);
            recorded.push(name.as_str(), self.marker.as_str());
        }
        for (name, value) in &self.cookies {
            set_request_cookie(wire, name, value);
            set_request_cookie(recorded, name, &self.marker);
        }
    }
}

/// Percent-encode every byte that is not unreserved, for any part of a URL.
fn url_encoded(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn json_escaped(value: &str) -> String {
    let quoted = Value::String(value.to_string()).to_string();
    quoted[1..quoted.len() - 1].to_string()
}

pub(crate) fn is_form(headers: &HeaderList) -> bool {
    headers
        .get("content-type")
        .is_some_and(|value| value.to_ascii_lowercase().contains("x-www-form-urlencoded"))
}

pub(crate) fn looks_like_json(body: &str) -> bool {
    matches!(body.trim_start().as_bytes().first(), Some(b'{' | b'['))
}

/// Fill each placeholder with its secret, encoded for where it stands.
pub(crate) fn fill(
    url: &mut String,
    headers: &mut HeaderList,
    body: &mut Vec<u8>,
    secrets: &[(String, Secret)],
) {
    for (placeholder, value) in secrets {
        if url.contains(placeholder.as_str()) {
            *url = url.replace(placeholder.as_str(), &url_encoded(value));
        }
        if headers
            .iter()
            .any(|(_, v)| v.contains(placeholder.as_str()))
        {
            *headers = headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.replace(placeholder.as_str(), value)))
                .collect();
        }
        if let Ok(text) = std::str::from_utf8(body)
            && text.contains(placeholder.as_str())
        {
            let encoded = if looks_like_json(text) {
                Zeroizing::new(json_escaped(value))
            } else if is_form(headers) {
                Zeroizing::new(form_urlencoded::byte_serialize(value.as_bytes()).collect())
            } else {
                value.clone()
            };
            *body = text.replace(placeholder.as_str(), &encoded).into_bytes();
        }
    }
}

/// Replace the value of each `Set-Cookie` line whose name `masked` picks with the marker, and
/// return the values taken out.
pub(crate) fn mask_set_cookies(
    headers: &mut HeaderList,
    marker: &str,
    masked: impl Fn(&str) -> bool,
) -> Vec<Secret> {
    let mut taken = Vec::new();
    if !headers.contains("set-cookie") {
        return taken;
    }
    *headers = headers
        .iter()
        .map(|(name, line)| {
            if name.eq_ignore_ascii_case("set-cookie") {
                let (pair, attributes) = line.find(';').map_or((line, ""), |at| line.split_at(at));
                if let Some((cookie, value)) = pair.split_once('=')
                    && masked(cookie.trim())
                    && !value.trim().is_empty()
                {
                    taken.push(Zeroizing::new(value.trim().to_string()));
                    return (name.to_string(), format!("{cookie}={marker}{attributes}"));
                }
            }
            (name.to_string(), line.to_string())
        })
        .collect();
    taken
}

fn is_secret_name(name: &str) -> bool {
    is_secret_field(name) || is_password_field(name) || is_csrf_name(name)
}

fn json_secrets(value: &Value, under_secret: bool, out: &mut Vec<Secret>) {
    match value {
        Value::Object(fields) => {
            for (name, inner) in fields {
                json_secrets(inner, is_secret_name(name), out);
            }
        }
        Value::Array(items) => {
            for item in items {
                json_secrets(item, under_secret, out);
            }
        }
        Value::String(text) if under_secret => out.push(Zeroizing::new(text.clone())),
        _ => {}
    }
}

/// The values of the query and fragment fields of `address` that `secret` names. `embedded`
/// is an address inside a longer text, such as `<url>; rel=next`.
fn address_secrets(
    address: &str,
    embedded: bool,
    secret: impl Fn(&str) -> bool,
    out: &mut Vec<Secret>,
) {
    for pair in address.split(['?', '#', '&']).skip(1) {
        // In HTML the `&` between two fields is written `&amp;`.
        let pair = pair.strip_prefix("amp;").unwrap_or(pair);
        let pair = match embedded {
            true => pair
                .split(['>', ';', ',', ' ', '"', '\''])
                .next()
                .unwrap_or(pair),
            false => pair,
        };
        let Some((name, value)) = pair.split_once('=') else {
            continue;
        };
        if secret(name) && !value.is_empty() {
            out.push(Zeroizing::new(value.to_string()));
            out.extend(
                form_urlencoded::parse(pair.as_bytes())
                    .filter(|(_, decoded)| decoded != value)
                    .map(|(_, decoded)| Zeroizing::new(decoded.into_owned())),
            );
        }
    }
}

static HTML_TAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?is)<(input|meta)\b((?:"[^"]*"|'[^']*'|[^>"'])*)>"#)
        .unwrap_or_else(|_| unreachable!())
});
static HTML_ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([^\s"'=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?"#)
        .unwrap_or_else(|_| unreachable!())
});

/// What a page hands on in its hidden fields (a `form_post` or SAML sign-in) and in the address
/// it refreshes to.
fn html_secrets(page: &str, out: &mut Vec<Secret>) {
    let secret = |name: &str| {
        is_secret_field(name)
            || is_csrf_name(name)
            || ["SAMLResponse", "code", "state"]
                .iter()
                .any(|field| name.eq_ignore_ascii_case(field))
    };
    for tag in HTML_TAG.captures_iter(page) {
        let (Some(element), Some(attributes)) = (tag.get(1), tag.get(2)) else {
            continue;
        };
        let attribute = |wanted: &str| {
            HTML_ATTRIBUTE
                .captures_iter(attributes.as_str())
                .find(|a| {
                    a.get(1)
                        .is_some_and(|name| name.as_str().eq_ignore_ascii_case(wanted))
                })
                .and_then(|a| a.get(2).or_else(|| a.get(3)).or_else(|| a.get(4)))
                .map_or("", |value| value.as_str())
        };
        if element.as_str().eq_ignore_ascii_case("meta") {
            if attribute("http-equiv").eq_ignore_ascii_case("refresh") {
                address_secrets(attribute("content"), true, secret, out);
            }
        } else if attribute("type").eq_ignore_ascii_case("hidden") && secret(attribute("name")) {
            let value = attribute("value");
            if !value.is_empty() {
                out.push(Zeroizing::new(value.to_string()));
            }
        }
    }
}

/// What the answer of a login step holds that must not be kept: the token the step takes, every
/// secret field and every credential header.
pub(crate) fn answer_secrets(
    headers: &HeaderList,
    body: &[u8],
    extractor: &TokenExtractor,
) -> Vec<Secret> {
    let mut out = Vec::new();
    let prefix = match extractor {
        TokenExtractor::SetCookieOnly => "",
        TokenExtractor::JsonPointer { value_prefix, .. }
        | TokenExtractor::PrefixSuffix { value_prefix, .. } => value_prefix,
    };
    if let Ok(Some((_, value))) = extractor.extract(body) {
        let token = value.strip_prefix(prefix).unwrap_or(&value);
        out.push(Zeroizing::new(token.to_string()));
    }
    if let Ok(json) = serde_json::from_slice::<Value>(body) {
        json_secrets(&json, false, &mut out);
    } else {
        out.extend(
            form_urlencoded::parse(body)
                .filter(|(name, value)| is_secret_name(name) && !value.is_empty())
                .map(|(_, value)| Zeroizing::new(value.into_owned())),
        );
        if let Ok(page) = std::str::from_utf8(body) {
            html_secrets(page, &mut out);
        }
    }
    // A redirect can carry the token, or the code that buys one, in its address.
    for (header, value) in headers.iter() {
        let location = header.eq_ignore_ascii_case("location");
        let cookie2 = header.eq_ignore_ascii_case("set-cookie2");
        if location
            || cookie2
            || header.eq_ignore_ascii_case("refresh")
            || header.eq_ignore_ascii_case("link")
        {
            let code = |name: &str| name == "code" || is_secret_name(name);
            address_secrets(value, !location, code, &mut out);
        }
        // The old form of `Set-Cookie`, which the jar does not read.
        if cookie2 {
            out.extend(
                value
                    .split(',')
                    .filter_map(|cookie| cookie.split(';').next()?.split_once('='))
                    .map(|(_, value)| value.trim().trim_matches('"'))
                    .filter(|value| !value.is_empty())
                    .map(|value| Zeroizing::new(value.to_string())),
            );
        }
    }
    out.extend(
        headers
            .iter()
            .filter(|(name, _)| {
                is_credential_header(name) && !name.eq_ignore_ascii_case("set-cookie")
            })
            .map(|(_, value)| Zeroizing::new(value.to_string())),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_in_headers_and_pages_of_an_answer_are_found() {
        let headers = HeaderList::from_iter([
            (
                "Refresh",
                "0; url=https://a.test/cb?access_token=InRefresh1",
            ),
            ("Link", "<https://a.test/n?token=InLink2>; rel=next"),
            ("Set-Cookie2", "sid=InCookie3; Path=/"),
        ]);
        let page = br#"<meta http-equiv="refresh" content="0;url=/cb?a=1&amp;code=InMeta4">
            <input type="hidden" name="SAMLResponse" value="InSaml5>x">
            <INPUT value='InState6' name=state TYPE=hidden>
            <input type="hidden" name="client_secret" value="InField7">
            <input type="text" name="token" value="Shown8">"#;
        let found = answer_secrets(&headers, page, &TokenExtractor::SetCookieOnly);
        let found: Vec<&str> = found.iter().map(|secret| secret.as_str()).collect();
        for secret in [
            "InRefresh1",
            "InLink2",
            "InCookie3",
            "InMeta4",
            "InSaml5>x",
            "InState6",
            "InField7",
        ] {
            assert!(found.contains(&secret), "{secret}: {found:?}");
        }
        assert!(!found.contains(&"Shown8"), "{found:?}");
    }

    #[test]
    fn a_length_that_was_right_stays_right_when_a_marker_is_taken_out() {
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 17\r\n\r\nt=[SESSION:alice]";
        assert_eq!(
            &*strip_raw(raw),
            b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\nt=".as_slice()
        );
        // One set wrong on purpose is the person's.
        let raw = b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nt=[SESSION:alice]";
        assert_eq!(
            &*strip_raw(raw),
            b"POST / HTTP/1.1\r\nContent-Length: 4\r\n\r\nt=".as_slice()
        );
    }
}
