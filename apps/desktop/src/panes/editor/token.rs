//! JSON Web Tokens as the editor and the Decoder's workbench take them apart: the tokens a
//! request carries and where ([`find`], [`replace`]), their segments as JSON text to edit, and
//! the tokens built from that text (signed, `alg: none`, key confusion). Header and claims are
//! only ever edited as text, so key order, repeated keys and digits stay as they were written.

use std::ops::Range;

use proxy::decoder_crypto::jwt_sign;
use proxy::{DecoderStep, inspect_jwt, run_decoder_pipeline};
use serde_json::{Map, Value};
use weft::Strings;

use super::raw::{self, Raw};
use crate::panes::repeater::wire::wire_len;

/// The longest token looked at: anything longer is not read as one.
const MAX_TOKEN: usize = 32 * 1024;
/// The most tokens listed of one message.
const MAX_FOUND: usize = 32;
/// The most bytes of a message looked through, and candidates tried, in one search.
const MAX_SCAN: usize = 1 << 20;
const MAX_TRIES: usize = 256;
/// The most characters of a parameter's name a place keeps.
const MAX_NAME: usize = 40;

/// Where in a request a token is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Place {
    Path,
    Query(String),
    Header(String),
    Cookie(String),
    Body(Option<String>),
}

/// A token in a message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// The token's bytes as the message writes them.
    pub span: Range<usize>,
    /// The token itself, percent escapes read.
    pub token: String,
    pub place: Place,
    /// How the message writes `.` and `=` where it does not write them as themselves.
    dot: Option<String>,
    pad: Option<String>,
}

/// One character of a run that could be a token, and the bytes that write it.
#[derive(Clone, Copy)]
struct Atom {
    c: u8,
    at: usize,
    len: usize,
}

fn b64(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')
}

/// The atom starting at `at`: a token character, `.` or `=`, each possibly percent-encoded.
fn atom(bytes: &[u8], at: usize) -> Option<Atom> {
    let c = *bytes.get(at)?;
    let (c, len) = match c {
        b'.' | b'=' => (c, 1),
        b'%' => match bytes.get(at + 1..at + 3)? {
            [b'2', b'E' | b'e'] => (b'.', 3),
            [b'3', b'D' | b'd'] => (b'=', 3),
            _ => return None,
        },
        c if b64(c) => (c, 1),
        _ => return None,
    };
    Some(Atom { c, at, len })
}

/// The tokens `message` (a raw request) carries, in order.
pub fn find(message: &str) -> Vec<Found> {
    let bytes = message.as_bytes();
    let scanned = bytes.len().min(MAX_SCAN);
    let mut search = Search {
        message,
        body: body_start(message),
        tries: 0,
        out: Vec::new(),
    };
    let mut run: Vec<Atom> = Vec::new();
    let mut at = 0;
    while at < scanned && !search.done() {
        match atom(bytes, at) {
            Some(a) if a.c != b'=' => {
                run.push(a);
                at += a.len;
            }
            // `=` is padding only before a `.`, or at the end of a signature; anywhere else it
            // parts a name from its value.
            Some(first) => {
                let mut pads = vec![first];
                let mut next = at + first.len;
                while let Some(a) = atom(bytes, next).filter(|a| a.c == b'=') {
                    pads.push(a);
                    next += a.len;
                }
                let after = atom(bytes, next).map(|a| a.c);
                let dots = run.iter().filter(|a| a.c == b'.').count();
                if after == Some(b'.') || (after.is_none() && dots >= 2) {
                    run.append(&mut pads);
                } else {
                    search.take(&run);
                    run.clear();
                }
                at = next;
            }
            None => {
                search.take(&run);
                run.clear();
                // Any other escape is one boundary: its digits are not part of what follows.
                at += match bytes.get(at..at + 3) {
                    Some([b'%', h, l]) if h.is_ascii_hexdigit() && l.is_ascii_hexdigit() => 3,
                    _ => 1,
                };
            }
        }
    }
    // A run the bound cut through is not a token: its end was not read.
    if atom(bytes, at).is_none() {
        search.take(&run);
    }
    search.out
}

/// Where the body of the raw request `message` starts; its length when it has none.
fn body_start(message: &str) -> usize {
    message.len() - Raw::parse(message).body.len()
}

/// One run of [`find`] over a message.
struct Search<'a> {
    message: &'a str,
    body: usize,
    tries: usize,
    out: Vec<Found>,
}

impl Search<'_> {
    fn done(&self) -> bool {
        self.out.len() >= MAX_FOUND || self.tries >= MAX_TRIES
    }

    /// The tokens in one run of token characters: three dot-separated segments that decode to a
    /// header and claims.
    fn take(&mut self, run: &[Atom]) {
        let message = self.message;
        let segments: Vec<&[Atom]> = run.split(|a| a.c == b'.').collect();
        let mut i = 0;
        while i + 2 < segments.len() && !self.done() {
            let three = &segments[i..i + 3];
            let length: usize = three.iter().map(|s| s.len()).sum::<usize>() + 2;
            // A JSON object's Base64 starts with `e` (`{`).
            let like = three[0].first().is_some_and(|a| a.c == b'e') && length <= MAX_TOKEN;
            let token = like.then(|| {
                three
                    .iter()
                    .map(|s| s.iter().map(|a| char::from(a.c)).collect::<String>())
                    .collect::<Vec<_>>()
                    .join(".")
            });
            self.tries += usize::from(token.is_some());
            let Some(token) = token.filter(|t| inspect_jwt(t).is_ok()) else {
                i += 1;
                continue;
            };
            let start = three[0][0].at;
            // The last segment may be empty: the token then ends after its second dot.
            let end = match three[2].last() {
                Some(a) => a.at + a.len,
                None => {
                    let claims = three[1].last().map_or(start, |a| a.at + a.len);
                    claims + atom(message.as_bytes(), claims).map_or(0, |a| a.len)
                }
            };
            let written = |c: u8, len: usize| {
                run.iter()
                    .find(|a| a.c == c && a.len == len && a.at >= start && a.at < end)
                    .map(|a| message[a.at..a.at + a.len].to_string())
            };
            self.out.push(Found {
                span: start..end,
                token,
                place: place(message, self.body, start),
                dot: written(b'.', 3),
                pad: written(b'=', 3),
            });
            i += 3;
        }
    }
}

fn name(text: &str) -> String {
    ui::text::sanitize_display(text.trim().chars().take(MAX_NAME).collect::<String>())
}

/// Where the byte `at` of the raw request `message`, its body starting at `body`, is.
fn place(message: &str, body: usize, at: usize) -> Place {
    let before = &message[..at];
    if at >= body && body < message.len() {
        return Place::Body(body_name(&message[body..at]));
    }
    let line = before.rfind('\n').map_or(before, |n| &before[n + 1..]);
    if line.len() == before.len() {
        return match line.contains('?') {
            true => {
                let part = line.rsplit(['?', '&']).next().unwrap_or_default();
                Place::Query(name(part.split_once('=').map_or("", |(n, _)| n)))
            }
            false => Place::Path,
        };
    }
    let Some((header, value)) = line.split_once(':') else {
        return Place::Header(String::new());
    };
    if header.eq_ignore_ascii_case("cookie") {
        let crumb = value.rsplit(';').next().unwrap_or_default();
        return Place::Cookie(name(crumb.split_once('=').map_or("", |(n, _)| n)));
    }
    Place::Header(name(header))
}

/// The JSON member or form parameter a body's text ending just before a token names.
fn body_name(before: &str) -> Option<String> {
    let found = match before.rfind('"') {
        // `"name": "…` with the token inside the string opened last.
        Some(open) => {
            let key = before[..open].trim_end().strip_suffix(':')?.trim_end();
            let key = key.strip_suffix('"')?;
            &key[key.rfind('"')? + 1..]
        }
        None => before.rsplit('&').next()?.split_once('=')?.0,
    };
    Some(name(found)).filter(|n| !n.is_empty() && !n.contains('\n'))
}

/// `message` with the token at `found` written as `token`, as that place writes it; every
/// other byte stays. A `Content-Length` that gave the body's length as it is sent goes on
/// giving it; any other, a second one too, is left as written.
pub fn replace(message: &str, found: &Found, token: &str) -> String {
    let mut written = token.to_string();
    if let Some(dot) = &found.dot {
        written = written.replace('.', dot);
    }
    if let Some(pad) = &found.pad {
        written = written.replace('=', pad);
    }
    let mut out = message.to_string();
    out.replace_range(found.span.clone(), &written);
    let body = body_start(message);
    if found.span.start < body {
        return out;
    }
    let (before, after) = (wire_len(&message[body..]), wire_len(&out[body..]));
    let mut at = 0;
    for line in message[..body].split_inclusive('\n') {
        let counted = raw::header_field(line.trim_end_matches(['\r', '\n']))
            .filter(|(n, v)| n.eq_ignore_ascii_case("content-length") && v.parse() == Ok(before));
        if let Some((_, value)) = counted {
            // The head comes before the token, so it is where it was.
            if let Some(i) = line.rfind(value) {
                out.replace_range(at + i..at + i + value.len(), &after.to_string());
            }
            break;
        }
        at += line.len();
    }
    out
}

/// Whether `found` is in a body sent in chunks, whose sizes an edit would not follow.
pub fn in_chunked_body(message: &str, found: &Found) -> bool {
    let req = Raw::parse(message);
    found.span.start >= message.len() - req.body.len()
        && req
            .header("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
}

// ---- Segments ----------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Header,
    Payload,
}

/// Why text cannot be the header or the claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonError {
    NotObject(Side),
    Invalid(Side, String),
}

impl JsonError {
    pub fn say(&self, words: &Strings) -> String {
        match self {
            Self::NotObject(side) => words
                .get(match side {
                    Side::Header => "decoder.jwt.header_not_object",
                    Side::Payload => "decoder.jwt.claims_not_object",
                })
                .to_string(),
            Self::Invalid(side, error) => words.format(
                match side {
                    Side::Header => "decoder.jwt.header_invalid",
                    Side::Payload => "decoder.jwt.claims_invalid",
                },
                &[("error", error)],
            ),
        }
    }
}

/// Why no token was built: the editors' JSON, or the signer's own words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    Json(JsonError),
    Signer(String),
}

impl From<JsonError> for BuildError {
    fn from(why: JsonError) -> Self {
        Self::Json(why)
    }
}

impl BuildError {
    pub fn say(&self, words: &Strings) -> String {
        match self {
            Self::Json(why) => why.say(words),
            Self::Signer(why) => why.clone(),
        }
    }
}

pub fn strip_bearer(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 7
        && trimmed.as_bytes()[..6].eq_ignore_ascii_case(b"bearer")
        && trimmed.as_bytes()[6].is_ascii_whitespace()
    {
        trimmed[6..].trim()
    } else {
        trimmed
    }
}

pub fn is_insecure_alg(alg: &str) -> bool {
    let lower = alg.trim().to_ascii_lowercase();
    lower.is_empty() || lower == "none" || lower == "missing"
}

/// A token's three dot-separated parts, whatever they hold.
pub fn token_parts(raw: &str) -> Option<[&str; 3]> {
    let mut parts = strip_bearer(raw).split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) => Some([h, p, s]),
        _ => None,
    }
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    let out = run_decoder_pipeline(bytes, &[DecoderStep::Base64UrlEncode]);
    String::from_utf8(out.final_output.0).unwrap_or_default()
}

pub fn decoded_text(segment: &str) -> String {
    let out = run_decoder_pipeline(segment.as_bytes(), &[DecoderStep::Base64UrlDecode]);
    String::from_utf8_lossy(&out.final_output.0).into_owned()
}

/// `json` with its white space laid out again: indented when `pretty`, else none. Only white
/// space changes, so keys keep their order and numbers their digits.
pub fn layout_json(json: &str, pretty: bool) -> String {
    let mut out = String::with_capacity(json.len());
    let mut depth = 0usize;
    let mut chars = json.chars().filter({
        let (mut quoted, mut escaped) = (false, false);
        move |&c| {
            let keep = quoted || !c.is_ascii_whitespace();
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = quoted;
            } else if c == '"' {
                quoted = !quoted;
            }
            keep
        }
    });
    let line = |out: &mut String, depth: usize| {
        if pretty {
            out.push('\n');
            out.extend(std::iter::repeat_n("  ", depth));
        }
    };
    let (mut quoted, mut escaped) = (false, false);
    let mut next = chars.next();
    while let Some(c) = next {
        next = chars.next();
        if quoted {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                quoted = false;
            }
            continue;
        }
        match c {
            '{' | '[' => {
                out.push(c);
                depth += 1;
                if !matches!(next, Some('}' | ']')) {
                    line(&mut out, depth);
                }
            }
            '}' | ']' => {
                depth = depth.saturating_sub(1);
                if !out.ends_with(['{', '[']) {
                    line(&mut out, depth);
                }
                out.push(c);
            }
            ',' => {
                out.push(c);
                line(&mut out, depth);
            }
            ':' if pretty => out.push_str(": "),
            _ => {
                quoted = c == '"';
                out.push(c);
            }
        }
    }
    out
}

/// A segment as its editor shows it: indented where it is JSON, else as it decodes. Claims
/// nested so that indenting them would many times their size stay as they are.
pub fn shown_json(segment: &str) -> String {
    let text = decoded_text(segment);
    if serde_json::from_str::<serde::de::IgnoredAny>(&text).is_ok() {
        let pretty = layout_json(&text, true);
        if pretty.len() <= 4 * text.len() + 4096 {
            return pretty;
        }
    }
    text
}

/// The editor's JSON as a token carries it; text that is not JSON is left as typed.
pub fn compact(text: &str) -> String {
    if serde_json::from_str::<serde::de::IgnoredAny>(text).is_ok() {
        layout_json(text, false)
    } else {
        text.to_string()
    }
}

/// The compact token for a header and claims as JSON text (encoded as given) and a signature
/// already in Base64URL.
pub fn assemble(header: &str, payload: &str, signature: &str) -> String {
    format!(
        "{}.{}.{signature}",
        b64url_encode(header.as_bytes()),
        b64url_encode(payload.as_bytes())
    )
}

/// The JSON text of a segment for the editor's `text`: the segment's own bytes while the
/// editor still shows them, else the text compacted.
pub fn segment_text(kept: &str, text: &str) -> String {
    if !kept.is_empty() && shown_json(kept) == text {
        decoded_text(kept)
    } else {
        compact(text)
    }
}

/// The token for the editors' header and claims, keeping what is already in `token`: the
/// signature, and each segment whose editor text is still what is shown for it, byte for
/// byte (a segment is not re-encoded from its lossy text unless it was edited).
pub fn reassemble(token: &str, header: &str, payload: &str) -> String {
    let [h, p, s] = token_parts(token).unwrap_or(["", "", ""]);
    let segment = |kept: &str, text: &str| {
        if !kept.is_empty() && shown_json(kept) == text {
            kept.to_string()
        } else {
            b64url_encode(compact(text).as_bytes())
        }
    };
    format!("{}.{}.{s}", segment(h, header), segment(p, payload))
}

pub fn parse_object(text: &str, side: Side) -> Result<Map<String, Value>, JsonError> {
    if text.trim().is_empty() {
        return Err(JsonError::NotObject(side));
    }
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(JsonError::NotObject(side)),
        Err(e) => Err(JsonError::Invalid(side, e.to_string())),
    }
}

/// Why `text` cannot be the header or the claims, none while it is empty (nothing typed yet).
pub fn object_error(text: &str, side: Side) -> Option<JsonError> {
    if text.trim().is_empty() {
        return None;
    }
    parse_object(text, side).err()
}

/// The header's text with every `alg` set to `alg`, or one added first: nothing else moves, so
/// no field is reordered and no repeated one is lost.
fn with_alg(header: &str, alg: &str) -> Result<String, BuildError> {
    parse_object(header, Side::Header)?;
    let value = Value::String(alg.into()).to_string();
    let mut out = header.to_string();
    let members = raw::members(header).unwrap_or_default();
    let mut found = false;
    for m in members.iter().rev() {
        if serde_json::from_str::<String>(&header[m.key.0..m.key.1]).is_ok_and(|k| k == "alg") {
            out.replace_range(m.value.0..m.value.1, &value);
            found = true;
        }
    }
    if !found && let Some(open) = out.find('{') {
        let comma = if members.is_empty() { "" } else { "," };
        out.insert_str(open + 1, &format!("\"alg\":{value}{comma}"));
    }
    Ok(out)
}

/// The token with the header's `alg` set to `none` and no signature.
pub fn alg_none_token(header: &str, payload: &str) -> Result<String, BuildError> {
    let header = with_alg(header, "none")?;
    parse_object(payload, Side::Payload)?;
    Ok(assemble(&header, payload, ""))
}

/// The token as HS256 signed with `public_key` as the HMAC secret: what a server that picks the
/// algorithm from the header accepts when it holds an RS256 public key.
pub fn key_confusion_token(
    header: &str,
    payload: &str,
    public_key: &str,
) -> Result<String, BuildError> {
    let header = with_alg(header, "HS256")?;
    jwt_sign(&header, payload, public_key).map_err(BuildError::Signer)
}

/// The token signed again with `secret`: HS384 and HS512 are kept, any other algorithm becomes
/// HS256.
pub fn resign_token(header: &str, payload: &str, secret: &str) -> Result<String, BuildError> {
    let parsed = parse_object(header, Side::Header)?;
    // The signer knows the names in capitals only, so a header's `hs512` is signed as HS512.
    let alg = match parsed.get("alg").and_then(Value::as_str) {
        Some(a) if a.eq_ignore_ascii_case("HS384") => "HS384",
        Some(a) if a.eq_ignore_ascii_case("HS512") => "HS512",
        _ => "HS256",
    };
    jwt_sign(&with_alg(header, alg)?, payload, secret).map_err(BuildError::Signer)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use proxy::decoder_crypto::jwt_verify;

    use super::*;

    const PUBLIC_KEY: &str =
        "-----BEGIN PUBLIC KEY-----\nMFwwDQYJKoZIhvcNAQEB\n-----END PUBLIC KEY-----\n";

    fn token(claims: &str) -> String {
        jwt_sign(r#"{"alg":"HS256","typ":"JWT"}"#, claims, "k1").unwrap()
    }

    #[test]
    fn a_token_is_replaced_where_it_is_and_nothing_else_moves() {
        let (old, new) = (token(r#"{"sub":"bob"}"#), token(r#"{"sub":"alice","a":1}"#));
        let (old_dots, new_dots) = (old.replace('.', "%2e"), new.replace('.', "%2e"));
        let form = format!("a=%20x&id_token={old}&b=+");
        let json = format!("{{ \"n\":1.50,\"access\": \"{old}\" ,\"z\":\"\\u0041\"}}");
        let body_case = |body: &str, kind: &str| {
            format!(
                "POST /t HTTP/1.1\r\nHost: a.test\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
        };
        let cases = [
            (
                format!("GET / HTTP/1.1\nAuthorization:  Bearer {old}\nX-A:  b \n\n"),
                Place::Header("Authorization".into()),
                &old,
                &new,
            ),
            (
                format!("GET / HTTP/1.1\nCookie: a=1; session={old}; z=%3D\n\n"),
                Place::Cookie("session".into()),
                &old,
                &new,
            ),
            (
                format!("GET /p%20q?x=1&jwt={old_dots}&y=%2E HTTP/1.1\nHost: a.test\n\n"),
                Place::Query("jwt".into()),
                &old_dots,
                &new_dots,
            ),
            (
                format!("GET / HTTP/1.1\nX-Auth: Bearer%20{old}\n\n"),
                Place::Header("X-Auth".into()),
                &old,
                &new,
            ),
        ];
        for (message, place, was, now) in cases {
            let found = find(&message);
            assert_eq!(found.len(), 1, "{message}");
            assert_eq!(
                (found[0].token.as_str(), &found[0].place),
                (old.as_str(), &place)
            );
            assert_eq!(
                replace(&message, &found[0], &new),
                message.replace(was, now)
            );
        }
        for (body, kind, name) in [
            (&form, "application/x-www-form-urlencoded", "id_token"),
            (&json, "application/json", "access"),
        ] {
            let message = body_case(body, kind);
            let found = find(&message);
            assert_eq!(found[0].place, Place::Body(Some(name.into())));
            assert_eq!(
                replace(&message, &found[0], &new),
                body_case(&body.replace(&old, &new), kind),
                "the body's length is counted again"
            );
        }
        // A length that did not count the body stays as it was.
        let odd = format!("POST / HTTP/1.1\nContent-Length: 3\n\nt={old}");
        assert_eq!(replace(&odd, &find(&odd)[0], &new), odd.replace(&old, &new));
    }

    #[test]
    fn every_token_of_a_request_is_listed_in_order() {
        let (a, b) = (token(r#"{"n":1}"#), token(r#"{"n":2}"#));
        let unsigned = format!("{}.", a.rsplit_once('.').unwrap().0);
        let message =
            format!("GET /?t={a} HTTP/1.1\nAuthorization: Bearer {b}\nCookie: u={unsigned}\n\n");
        let found = find(&message);
        let tokens: Vec<&str> = found.iter().map(|f| f.token.as_str()).collect();
        assert_eq!(tokens, [a.as_str(), b.as_str(), unsigned.as_str()]);
        assert_eq!(&message[found[2].span.clone()], unsigned);
    }

    #[test]
    fn signing_alg_none_and_key_confusion_pass_the_verifier_and_keep_every_field() {
        let header = r#"{"typ":"JWT","alg":"RS256","kid":"1","kid":"2","alg":"RS256"}"#;
        let claims = r#"{"z":1,"admin":false,"admin":true,"big":12345678901234567890}"#;

        let confused = key_confusion_token(header, claims, PUBLIC_KEY).unwrap();
        assert!(jwt_verify(&confused, PUBLIC_KEY).unwrap().valid);
        let [h, p, _] = token_parts(&confused).unwrap();
        assert_eq!(
            decoded_text(h),
            r#"{"typ":"JWT","alg":"HS256","kid":"1","kid":"2","alg":"HS256"}"#
        );
        assert_eq!(decoded_text(p), claims);

        let none = alg_none_token(header, claims).unwrap();
        let [h, p, s] = token_parts(&none).unwrap();
        assert_eq!((decoded_text(p).as_str(), s), (claims, ""));
        assert!(decoded_text(h).contains(r#""alg":"none""#) && !decoded_text(h).contains("RS256"));

        let resigned = resign_token(header, claims, "s3cret").unwrap();
        assert!(jwt_verify(&resigned, "s3cret").unwrap().valid);
        assert!(!jwt_verify(&resigned, "other").unwrap().valid);
    }

    #[test]
    fn huge_and_hostile_text_neither_hangs_nor_panics() {
        let deep = b64url_encode(
            format!("{{\"a\":{}1{}}}", "[".repeat(5000), "]".repeat(5000)).as_bytes(),
        );
        let head = b64url_encode(br#"{"alg":"HS256"}"#);
        let huge = b64url_encode(format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_TOKEN)).as_bytes());
        for text in [
            format!("GET /?t={head}.{deep}. HTTP/1.1\n\n"),
            format!("GET /?t={head}.{huge}. HTTP/1.1\n\n"),
            "e.".repeat(200_000),
            format!("{}=.%.%2.%é.{head}..", "=".repeat(100_000)),
            "ey\u{2028}J.é.%3D%3D%".to_string(),
        ] {
            assert!(find(&text).is_empty(), "{}", text.len());
        }
        let many = format!("{head}.{}. ", b64url_encode(b"{}")).repeat(100);
        assert_eq!(find(&many).len(), MAX_FOUND);
        // Claims nested as deep as is read are shown, not laid out into many times their size.
        let nested = format!(
            "{{\"a\":{}{}1{}}}",
            "[".repeat(100),
            "1,".repeat(5000),
            "]".repeat(100)
        );
        assert_eq!(shown_json(&b64url_encode(nested.as_bytes())), nested);
    }

    #[test]
    fn content_length_follows_the_token_only_where_it_counted_the_body_as_sent() {
        let (old, new) = (token(r#"{"sub":"bob"}"#), token(r#"{"sub":"alice","a":1}"#));
        // Lines end in LF here; each is sent as CRLF.
        let body = format!("one\ntwo é\nt={old}");
        let sent = |body: &str| body.len() + 2;
        let message = |first: usize, second: usize, body: &str| {
            format!("POST / HTTP/1.1\nContent-Length:  {first}\ncontent-length: {second}\n\n{body}")
        };
        let edited = body.replace(&old, &new);
        for (first, second, want) in [
            (sent(&body), 3, (sent(&edited), 3)),
            (3, sent(&body), (3, sent(&edited))),
            (3, 4, (3, 4)),
        ] {
            let before = message(first, second, &body);
            assert_eq!(
                replace(&before, &find(&before)[0], &new),
                message(want.0, want.1, &edited),
                "{first} {second}"
            );
        }
        let chunked = format!("POST / HTTP/1.1\nTransfer-Encoding: chunked\n\n9\nt={old}\n0\n\n");
        assert!(in_chunked_body(&chunked, &find(&chunked)[0]));
        let header = format!("POST / HTTP/1.1\nTransfer-Encoding: chunked\nA: {old}\n\n0\n\n");
        assert!(!in_chunked_body(&header, &find(&header)[0]));
    }

    #[test]
    fn a_token_the_scan_bound_cuts_through_is_not_listed() {
        let t = token(r#"{"sub":"bob"}"#);
        let at = |end: usize| format!("{}{t} x", " ".repeat(end - t.len()));
        assert_eq!(find(&at(MAX_SCAN))[0].token, t);
        assert!(find(&at(MAX_SCAN + 1)).is_empty());
        assert!(find(&at(MAX_SCAN + t.len() / 2)).is_empty());
    }
}
